// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"slices"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"

	kubeutils "github.com/gardener/diki/pkg/kubernetes/utils"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
)

var (
	_ rule.Rule              = &RulePSSB006{}
	_ rule.Severity          = &RulePSSB006{}
	_ option.Option          = &OptionsPSSB006{}
	_ option.MergeableOption = &OptionsPSSB006{}
)

type RulePSSB006 struct {
	Client  client.Client
	Options *OptionsPSSB006
}

func (r *RulePSSB006) ID() string {
	return "PSS-B006"
}

func (r *RulePSSB006) Name() string {
	return "Host Ports"
}

func (r *RulePSSB006) Severity() rule.SeverityLevel {
	return rule.SeverityMedium
}

type OptionsPSSB006 struct {
	AcceptedPods []option.AcceptedNamespacedObject `json:"acceptedPods" yaml:"acceptedPods"`
}

// Validate validates that option configurations are correctly defined.
func (o OptionsPSSB006) Validate(fldPath *field.Path) field.ErrorList {
	var allErrs field.ErrorList

	acceptedPodsPath := fldPath.Child("acceptedPods")

	for pIdx, p := range o.AcceptedPods {
		allErrs = append(allErrs, p.Validate(acceptedPodsPath.Index(pIdx))...)
	}

	return allErrs
}

// Merge returns a new OptionsPSSB006 that is the result of merging other into the receiver.
// AcceptedPods slices are concatenated. If other is not *OptionsPSSB006, an error is returned.
func (o *OptionsPSSB006) Merge(other option.MergeableOption) (option.MergeableOption, error) {
	if option.IsNilValue(other) {
		return o, nil
	}

	otherOpts, err := option.AssertSameType[*OptionsPSSB006](other)
	if err != nil {
		return nil, err
	}

	merged := &OptionsPSSB006{
		AcceptedPods: make([]option.AcceptedNamespacedObject, 0, len(o.AcceptedPods)+len(otherOpts.AcceptedPods)),
	}
	merged.AcceptedPods = append(merged.AcceptedPods, o.AcceptedPods...)
	merged.AcceptedPods = append(merged.AcceptedPods, otherOpts.AcceptedPods...)

	return merged, nil
}

// Run implements [rule.Rule].
func (r *RulePSSB006) Run(ctx context.Context) (rule.RuleResult, error) {
	const hostPortFailMessage = "Pod has the ability to use host ports."

	var (
		checkResults []rule.CheckResult

		// getHostPorts returns all host ports set on the given container ports.
		getHostPorts = func(ports []corev1.ContainerPort) []int32 {
			var hostPorts []int32
			for _, p := range ports {
				if p.HostPort != 0 {
					hostPorts = append(hostPorts, p.HostPort)
				}
			}
			return hostPorts
		}
	)

	pods, err := kubeutils.GetPods(ctx, r.Client, "", labels.NewSelector(), 300)
	if err != nil {
		return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget("kind", "PodList"))), nil
	}

	if len(pods) == 0 {
		return rule.Result(r, rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())), nil
	}

	filteredPods := kubeutils.FilterPodsByOwnerRef(pods)

	namespaces, err := kubeutils.GetNamespaces(ctx, r.Client)
	if err != nil {
		return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget("kind", "NamespaceList"))), nil
	}

	replicaSets, err := kubeutils.GetReplicaSets(ctx, r.Client, "", labels.NewSelector(), 300)
	if err != nil {
		return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget("kind", "ReplicaSetList"))), nil
	}

	for _, pod := range filteredPods {
		var (
			failedPodCheckResults []rule.CheckResult
			podTarget             = kubeutils.TargetWithPod(rule.NewTarget(), pod, replicaSets)
		)

		for _, c := range slices.Concat(pod.Spec.Containers, pod.Spec.InitContainers) {
			for _, hostPort := range getHostPorts(c.Ports) {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(hostPortFailMessage, podTarget.With("container", c.Name, "hostPort", strconv.Itoa(int(hostPort)))))
			}
		}

		for _, c := range pod.Spec.EphemeralContainers {
			for _, hostPort := range getHostPorts(c.Ports) {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(hostPortFailMessage, podTarget.With("container", c.Name, "hostPort", strconv.Itoa(int(hostPort)))))
			}
		}

		if len(failedPodCheckResults) == 0 {
			checkResults = append(checkResults, rule.PassedCheckResult("Pod does not have the ability to use host ports.", podTarget))
			continue
		}

		accepted, justification, err := r.accepted(pod.Labels, namespaces[pod.Namespace].Labels)
		if err != nil {
			return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget())), nil
		}

		if accepted {
			msg := cmp.Or(justification, "Pod accepted to have the ability to use host ports.")
			checkResults = append(checkResults, rule.AcceptedCheckResult(msg, podTarget))
			continue
		}

		checkResults = append(checkResults, failedPodCheckResults...)
	}

	return rule.Result(r, checkResults...), nil
}

func (r *RulePSSB006) accepted(podLabels, namespaceLabels map[string]string) (bool, string, error) {
	if r.Options == nil {
		return false, "", nil
	}

	for _, acceptedPod := range r.Options.AcceptedPods {
		if matches, err := acceptedPod.Matches(podLabels, namespaceLabels); err != nil {
			return false, "", err
		} else if matches {
			return true, acceptedPod.Justification, nil
		}
	}

	return false, "", nil
}
