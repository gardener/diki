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
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/component-base/version"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gardener/diki/imagevector"
	intutils "github.com/gardener/diki/pkg/internal/utils"
	"github.com/gardener/diki/pkg/kubernetes/pod"
	kubeutils "github.com/gardener/diki/pkg/kubernetes/utils"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/images"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
	"github.com/gardener/diki/pkg/shared/provider"
	disaoption "github.com/gardener/diki/pkg/shared/ruleset/disak8sstig/option"
)

var (
	_ rule.Rule              = &Rule242448{}
	_ rule.Severity          = &Rule242448{}
	_ option.Option          = &Options242448{}
	_ option.MergeableOption = &Options242448{}
)

type Rule242448 struct {
	InstanceID string
	Client     client.Client
	PodContext pod.PodContext
	Options    *Options242448
	Logger     provider.Logger
}

type Options242448 struct {
	*option.ClusterObjectSelector
	*disaoption.FileOwnerOptions
}

func (o *Options242448) Merge(other option.MergeableOption) (option.MergeableOption, error) {
	if option.IsNilValue(other) {
		return o, nil
	}

	otherOpts, err := option.AssertSameType[*Options242448](other)
	if err != nil {
		return nil, err
	}

	merged := &Options242448{}

	if o.ClusterObjectSelector != nil {
		mergedSelector, err := o.ClusterObjectSelector.Merge(otherOpts.ClusterObjectSelector)
		if err != nil {
			return nil, err
		}
		if merged.ClusterObjectSelector, err = intutils.AssertType[*option.ClusterObjectSelector](mergedSelector); err != nil {
			return nil, err
		}
	} else {
		merged.ClusterObjectSelector = otherOpts.ClusterObjectSelector
	}

	if o.FileOwnerOptions != nil {
		mergedFileOwner, err := o.FileOwnerOptions.Merge(otherOpts.FileOwnerOptions)
		if err != nil {
			return nil, err
		}
		if merged.FileOwnerOptions, err = intutils.AssertType[*disaoption.FileOwnerOptions](mergedFileOwner); err != nil {
			return nil, err
		}
	} else {
		merged.FileOwnerOptions = otherOpts.FileOwnerOptions
	}

	return merged, nil
}

func (o Options242448) Validate(fldPath *field.Path) field.ErrorList {
	var allErrs field.ErrorList

	if o.ClusterObjectSelector != nil {
		allErrs = append(allErrs, o.ClusterObjectSelector.Validate(fldPath)...)
	}
	if o.FileOwnerOptions != nil {
		return append(allErrs, o.FileOwnerOptions.Validate(fldPath)...)
	}
	return allErrs
}

func (r *Rule242448) ID() string {
	return ID242448
}

func (r *Rule242448) Name() string {
	return "The Kubernetes Kube Proxy kubeconfig must be owned by root."
}

func (r *Rule242448) Severity() rule.SeverityLevel {
	return rule.SeverityMedium
}

func (r *Rule242448) Run(ctx context.Context) (rule.RuleResult, error) {
	var (
		checkResults            []rule.CheckResult
		options                 = disaoption.FileOwnerOptions{}
		kubeProxyContainerNames = []string{"kube-proxy", "proxy"}
		kubeProxySelector       = option.ClusterObjectSelector{
			LabelSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"role": "proxy"},
			},
		}
	)

	if r.Options != nil {
		if r.Options.FileOwnerOptions != nil {
			options = *r.Options.FileOwnerOptions
		}
		if r.Options.ClusterObjectSelector != nil {
			kubeProxySelector = *r.Options.ClusterObjectSelector
		}
	}
	if len(options.ExpectedFileOwner.Users) == 0 {
		options.ExpectedFileOwner.Users = []string{"0"}
	}
	if len(options.ExpectedFileOwner.Groups) == 0 {
		options.ExpectedFileOwner.Groups = []string{"0"}
	}

	target := rule.NewTarget()
	allPods, err := kubeutils.GetPods(ctx, r.Client, "", labels.NewSelector(), 300)
	if err != nil {
		return rule.Result(r, rule.ErroredCheckResult(err.Error(), target.With("kind", "PodList"))), nil
	}

	var pods []corev1.Pod
	for _, p := range allPods {
		if matches, err := kubeProxySelector.Matches(p.Labels); err != nil {
			return rule.Result(r, rule.ErroredCheckResult(err.Error(), target)), nil
		} else if matches {
			pods = append(pods, p)
		}
	}

	if len(pods) == 0 {
		return rule.Result(r, rule.ErroredCheckResult("kube-proxy pods not found", target)), nil
	}

	nodes, err := kubeutils.GetNodes(ctx, r.Client, 300)
	if err != nil {
		return rule.Result(r, rule.ErroredCheckResult(err.Error(), target.With("kind", "NodeList"))), nil
	}

	replicaSets, err := kubeutils.GetReplicaSets(ctx, r.Client, "", labels.NewSelector(), 300)
	if err != nil {
		return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget("kind", "ReplicaSetList"))), nil
	}

	nodesAllocatablePods := kubeutils.GetNodesAllocatablePodsNum(allPods, nodes)
	groupedPods, checks := kubeutils.SelectPodOfReferenceGroup(pods, replicaSets, nodesAllocatablePods, target)
	checkResults = append(checkResults, checks...)
	image, err := imagevector.ImageVector().FindImage(images.DikiOpsImageName)
	if err != nil {
		return rule.RuleResult{}, fmt.Errorf("failed to find image version for %s: %w", images.DikiOpsImageName, err)
	}
	image.WithOptionalTag(version.Get().GitVersion)

	for nodeName, pods := range groupedPods {
		podName := fmt.Sprintf("diki-%s-%s", r.ID(), Generator.Generate(10))
		execPodTarget := target.With("name", podName, "namespace", "kube-system", "kind", "Pod")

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

		slices.SortFunc(pods, func(a, b corev1.Pod) int {
			return cmp.Compare(a.Name, b.Name)
		})

		for _, pod := range pods {
			var (
				selectedFileStats []intutils.FileStats
				podTarget         = kubeutils.TargetWithPod(rule.NewTarget(), pod, replicaSets)
			)

			rawKubeProxyCommand, err := kubeutils.GetContainerCommand(pod, kubeProxyContainerNames...)
			if err != nil {
				checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), podTarget))
				continue
			}

			kubeconfigPath, err := r.getKubeProxyFlagValue(rawKubeProxyCommand, "kubeconfig")
			if err != nil {
				checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), podTarget))
				continue
			}

			configPath, err := r.getKubeProxyFlagValue(rawKubeProxyCommand, "config")
			if err != nil {
				checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), podTarget))
				continue
			}

			kubeProxyContainerID, err := intutils.GetContainerID(pod, kubeProxyContainerNames...)
			if err != nil {
				checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), podTarget))
				continue
			}

			kubeProxyMounts, err := intutils.GetContainerMounts(ctx, execContainerPath, podExecutor, kubeProxyContainerID)
			if err != nil {
				checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), execPodTarget))
				continue
			}

			if len(configPath) != 0 {
				configSourcePath, err := kubeutils.FindFileMountSource(configPath, kubeProxyMounts)
				if err != nil {
					checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), podTarget))
					continue
				}

				configFileStats, err := intutils.GetSingleFileStats(ctx, podExecutor, configSourcePath)
				if err != nil {
					checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), execPodTarget))
					continue
				}

				selectedFileStats = append(selectedFileStats, configFileStats)

				// if the --kubeconfig path is not set then we read the configfile to get the kubeconfig
				// https://github.com/kubernetes/kubernetes/blob/2016fab3085562b4132e6d3774b6ded5ba9939fd/cmd/kube-proxy/app/server.go#L775
				if len(kubeconfigPath) == 0 {
					kubeProxyConfig, err := kubeutils.GetKubeProxyConfig(ctx, podExecutor, configSourcePath)
					if err != nil {
						checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), execPodTarget))
						continue
					}

					kubeconfigPath = kubeProxyConfig.ClientConnection.Kubeconfig
				}
			}

			if len(kubeconfigPath) == 0 {
				checkResults = append(checkResults, rule.PassedCheckResult("Kube-proxy uses in-cluster kubeconfig", podTarget))
				continue
			}

			kubeconfigSourcePath, err := kubeutils.FindFileMountSource(kubeconfigPath, kubeProxyMounts)
			if err != nil {
				checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), podTarget))
				continue
			}

			kubeconfigFileStats, err := intutils.GetSingleFileStats(ctx, podExecutor, kubeconfigSourcePath)
			if err != nil {
				checkResults = append(checkResults, rule.ErroredCheckResult(err.Error(), execPodTarget))
				continue
			}

			selectedFileStats = append(selectedFileStats, kubeconfigFileStats)

			for _, fileStats := range selectedFileStats {
				checkResults = append(checkResults,
					intutils.MatchFileOwnersCases(fileStats, options.ExpectedFileOwner.Users, options.ExpectedFileOwner.Groups, podTarget)...)
			}
		}
	}

	return rule.Result(r, checkResults...), nil
}

func (r *Rule242448) getKubeProxyFlagValue(rawCommand, flag string) (string, error) {
	valueSlice := kubeutils.FindFlagValueRaw(strings.Split(rawCommand, " "), flag)

	if len(valueSlice) == 0 {
		return "", nil
	}
	if len(valueSlice) > 1 {
		return "", fmt.Errorf("kube-proxy %s flag has been set more than once", flag)
	}
	return valueSlice[0], nil
}
