// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"

	kubeutils "github.com/gardener/diki/pkg/kubernetes/utils"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
)

var (
	_ rule.Rule              = &RulePSSB009{}
	_ rule.Severity          = &RulePSSB009{}
	_ option.Option          = &OptionsPSSB009{}
	_ option.MergeableOption = &OptionsPSSB009{}
)

type RulePSSB009 struct {
	Client  client.Client
	Options *OptionsPSSB009
}

type OptionsPSSB009 struct {
	AcceptedPods []option.AcceptedNamespacedObject `json:"acceptedPods" yaml:"acceptedPods"`
}

// Validate validates that option configurations are correctly defined.
func (o OptionsPSSB009) Validate(fldPath *field.Path) field.ErrorList {
	var allErrs field.ErrorList

	acceptedPodsPath := fldPath.Child("acceptedPods")

	for pIdx, p := range o.AcceptedPods {
		allErrs = append(allErrs, p.Validate(acceptedPodsPath.Index(pIdx))...)
	}

	return allErrs
}

// Merge returns a new OptionsPSSB009 that is the result of merging other into the receiver.
// AcceptedPods slices are concatenated. If other is not *OptionsPSSB009, an error is returned.
func (o *OptionsPSSB009) Merge(other option.MergeableOption) (option.MergeableOption, error) {
	if option.IsNilValue(other) {
		return o, nil
	}

	otherOpts, err := option.AssertSameType[*OptionsPSSB009](other)
	if err != nil {
		return nil, err
	}

	merged := &OptionsPSSB009{
		AcceptedPods: make([]option.AcceptedNamespacedObject, 0, len(o.AcceptedPods)+len(otherOpts.AcceptedPods)),
	}
	merged.AcceptedPods = append(merged.AcceptedPods, o.AcceptedPods...)
	merged.AcceptedPods = append(merged.AcceptedPods, otherOpts.AcceptedPods...)

	return merged, nil
}

func (r *RulePSSB009) ID() string {
	return "PSS-B009"
}

func (r *RulePSSB009) Name() string {
	return "SELinux"
}

func (r *RulePSSB009) Severity() rule.SeverityLevel {
	return rule.SeverityMedium
}

// Run implements [rule.Rule].
func (r *RulePSSB009) Run(ctx context.Context) (rule.RuleResult, error) {
	const seLinuxFailMessage = "Pod has the ability to set forbidden SELinux options."

	type seLinuxViolation struct{ key, value string }

	var (
		checkResults = []rule.CheckResult{}
		allowedTypes = []string{"container_t", "container_init_t", "container_kvm_t", "container_engine_t"}

		getSeLinuxViolations = func(opts *corev1.SELinuxOptions) []seLinuxViolation {
			if opts == nil {
				return nil
			}
			var violations []seLinuxViolation
			if opts.User != "" {
				violations = append(violations, seLinuxViolation{"seLinuxUser", opts.User})
			}
			if opts.Role != "" {
				violations = append(violations, seLinuxViolation{"seLinuxRole", opts.Role})
			}
			if opts.Type != "" && !slices.Contains(allowedTypes, opts.Type) {
				violations = append(violations, seLinuxViolation{"seLinuxType", opts.Type})
			}
			return violations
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

		if pod.Spec.SecurityContext != nil {
			for _, v := range getSeLinuxViolations(pod.Spec.SecurityContext.SELinuxOptions) {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(seLinuxFailMessage, podTarget.With(v.key, v.value)))
			}
		}

		for _, c := range slices.Concat(pod.Spec.Containers, pod.Spec.InitContainers) {
			if c.SecurityContext != nil {
				for _, v := range getSeLinuxViolations(c.SecurityContext.SELinuxOptions) {
					failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(seLinuxFailMessage, podTarget.With("container", c.Name, v.key, v.value)))
				}
			}
		}

		for _, c := range pod.Spec.EphemeralContainers {
			if c.SecurityContext != nil {
				for _, v := range getSeLinuxViolations(c.SecurityContext.SELinuxOptions) {
					failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(seLinuxFailMessage, podTarget.With("container", c.Name, v.key, v.value)))
				}
			}
		}

		if len(failedPodCheckResults) == 0 {
			checkResults = append(checkResults, rule.PassedCheckResult("Pod does not have the ability to set forbidden SELinux options.", podTarget))
			continue
		}

		accepted, justification, err := r.accepted(pod.Labels, namespaces[pod.Namespace].Labels)
		if err != nil {
			return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget())), nil
		}

		if accepted {
			msg := cmp.Or(justification, "Pod accepted to have the ability to set forbidden SELinux options.")
			checkResults = append(checkResults, rule.AcceptedCheckResult(msg, podTarget))
			continue
		}

		checkResults = append(checkResults, failedPodCheckResults...)
	}

	return rule.Result(r, checkResults...), nil
}

func (r *RulePSSB009) accepted(podLabels, namespaceLabels map[string]string) (bool, string, error) {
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
