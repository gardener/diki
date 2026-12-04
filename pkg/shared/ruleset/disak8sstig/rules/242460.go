// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/component-base/version"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gardener/diki/imagevector"
	intutils "github.com/gardener/diki/pkg/internal/utils"
	"github.com/gardener/diki/pkg/kubernetes/pod"
	kubeutils "github.com/gardener/diki/pkg/kubernetes/utils"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/images"
	"github.com/gardener/diki/pkg/shared/provider"
)

var (
	_ rule.Rule     = &Rule242460{}
	_ rule.Severity = &Rule242460{}
)

type Rule242460 struct {
	InstanceID      string
	Client          client.Client
	Namespace       string
	PodContext      pod.PodContext
	DeploymentNames []string
	Logger          provider.Logger
}

func (r *Rule242460) ID() string {
	return ID242460
}

func (r *Rule242460) Name() string {
	return "The Kubernetes admin.conf must have file permissions set to 644 or more restrictive."
}

func (r *Rule242460) Severity() rule.SeverityLevel {
	return rule.SeverityMedium
}

func (r *Rule242460) Run(ctx context.Context) (rule.RuleResult, error) {
	var checkResults []rule.CheckResult
	deploymentNames := []string{"kube-apiserver", "kube-controller-manager", "kube-scheduler"}

	if r.DeploymentNames != nil {
		deploymentNames = r.DeploymentNames
	}

	target := rule.NewTarget()
	allPods, err := kubeutils.GetPods(ctx, r.Client, "", labels.NewSelector(), 300)
	if err != nil {
		return rule.Result(r, rule.ErroredCheckResult(err.Error(), target.With("kind", "PodList"))), nil
	}
	var checkPods []corev1.Pod

	for _, deploymentName := range deploymentNames {
		pods, err := kubeutils.GetDeploymentPods(ctx, r.Client, deploymentName, r.Namespace)
		if err != nil {
			checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), target))
			continue
		}

		if len(pods) == 0 {
			checkResults = append(checkResults, rule.ErroredCheckResult("pods not found for deployment", target.With("name", deploymentName, "kind", "Deployment", "namespace", r.Namespace)))
			continue
		}

		checkPods = append(checkPods, pods...)
	}

	if len(checkPods) == 0 {
		return rule.Result(r, checkResults...), nil
	}

	nodes, err := kubeutils.GetNodes(ctx, r.Client, 300)
	if err != nil {
		return rule.Result(r, rule.ErroredCheckResult(err.Error(), target.With("kind", "NodeList"))), nil
	}

	replicaSets, err := kubeutils.GetReplicaSets(ctx, r.Client, r.Namespace, labels.NewSelector(), 300)
	if err != nil {
		return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget("namespace", r.Namespace, "kind", "ReplicaSetList"))), nil
	}

	nodesAllocatablePods := kubeutils.GetNodesAllocatablePodsNum(allPods, nodes)
	groupedPods, checks := kubeutils.SelectPodOfReferenceGroup(checkPods, replicaSets, nodesAllocatablePods, target)
	checkResults = append(checkResults, checks...)
	image, err := imagevector.ImageVector().FindImage(images.DikiOpsImageName)
	if err != nil {
		return rule.RuleResult{}, fmt.Errorf("failed to find image version for %s: %w", images.DikiOpsImageName, err)
	}
	image.WithOptionalTag(version.Get().GitVersion)

	for nodeName, pods := range groupedPods {
		var (
			podName       = fmt.Sprintf("diki-%s-%s", r.ID(), Generator.Generate(10))
			execPodTarget = target.With("name", podName, "namespace", "kube-system", "kind", "Pod")
		)

		defer func() {
			timeoutCtx, cancel := context.WithTimeout(context.Background(), time.Second*30)
			defer cancel()

			if err := r.PodContext.Delete(timeoutCtx, podName, "kube-system"); err != nil {
				r.Logger.Error(err.Error())
			}
		}()

		additionalLabels := map[string]string{pod.LabelInstanceID: r.InstanceID}
		podExecutor, err := r.PodContext.Create(ctx, pod.NewPrivilegedPod(podName, "kube-system", image.String(), nodeName, additionalLabels))
		if err != nil {
			checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), execPodTarget))
			continue
		}

		execPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      podName,
				Namespace: "kube-system",
			},
		}

		if err := r.Client.Get(ctx, client.ObjectKeyFromObject(execPod), execPod); err != nil {
			checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), execPodTarget))
			continue
		}

		if len(execPod.Status.ContainerStatuses) == 0 {
			checkResults = append(checkResults, rule.ErroredCheckResult("exec pod has no container statuses", execPodTarget))
			continue
		}

		execContainerID := execPod.Status.ContainerStatuses[0].ContainerID
		execBaseContainerID, found := strings.CutPrefix(execContainerID, "containerd://")
		if !found {
			checkResults = append(checkResults, rule.ErroredCheckResult("unexpected format for container ID", execPodTarget))
			continue
		}
		execContainerPath := fmt.Sprintf("/run/containerd/io.containerd.runtime.v2.task/k8s.io/%s/rootfs", execBaseContainerID)

		// TODO: this is done only because it makes testing this function easier
		// can be reworked so that the call to sort is removed
		slices.SortFunc(pods, func(a, b corev1.Pod) int {
			return cmp.Compare(a.Name, b.Name)
		})

		// The rule is not explained in details and it is ambiguous
		// It refers to kubeconfigs (and other configuration files?)
		// This is why we check all files and not only specific ones
		for _, pod := range pods {
			excludedSources := []string{"/lib/modules", "/usr/share/ca-certificates", "/var/log/journal"}
			mappedFileStats, err := intutils.GetMountedFilesStats(ctx, execContainerPath, podExecutor, pod, excludedSources)
			if err != nil {
				checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), execPodTarget))
			}

			expectedFilePermissionsMax := "644"
			for containerName, fileStats := range mappedFileStats {
				for _, fileStat := range fileStats {

					containerTarget := kubeutils.TargetWithPod(rule.NewTarget("containerName", containerName), pod, replicaSets)
					exceedFilePermissions, err := intutils.ExceedFilePermissions(fileStat.Permissions, expectedFilePermissionsMax)
					if err != nil {
						checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), containerTarget))
						continue
					}

					if exceedFilePermissions {
						detailedTarget := containerTarget.With("details", fmt.Sprintf("fileName: %s, permissions: %s, expectedPermissionsMax: %s", fileStat.Path, fileStat.Permissions, expectedFilePermissionsMax))
						checkResults = append(checkResults, rule.FailedCheckResult("File has too wide permissions", detailedTarget))
						continue
					}

					detailedTarget := containerTarget.With("details", fmt.Sprintf("fileName: %s, permissions: %s", fileStat.Path, fileStat.Permissions))
					checkResults = append(checkResults, rule.PassedCheckResult("File has expected permissions", detailedTarget))
				}
			}
		}
	}

	return rule.Result(r, checkResults...), nil
}
