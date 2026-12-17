// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"

	kubeutils "github.com/gardener/diki/pkg/kubernetes/utils"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
)

var (
	_ rule.Rule              = &RulePSSB004{}
	_ rule.Severity          = &RulePSSB004{}
	_ option.Option          = &OptionsPSSB004{}
	_ option.MergeableOption = &OptionsPSSB004{}
)

type RulePSSB004 struct {
	Client  client.Client
	Options *OptionsPSSB004
}

func (r *RulePSSB004) ID() string {
	return "PSS-B004"
}

func (r *RulePSSB004) Name() string {
	return "Capabilities (Baseline)"
}

func (r *RulePSSB004) Severity() rule.SeverityLevel {
	return rule.SeverityMedium
}

type OptionsPSSB004 struct {
	AcceptedPods []option.AcceptedNamespacedObject `json:"acceptedPods" yaml:"acceptedPods"`
}

// Validate validates that option configurations are correctly defined.
func (o OptionsPSSB004) Validate(fldPath *field.Path) field.ErrorList {
	var allErrs field.ErrorList

	acceptedPodsPath := fldPath.Child("acceptedPods")

	for pIdx, p := range o.AcceptedPods {
		allErrs = append(allErrs, p.Validate(acceptedPodsPath.Index(pIdx))...)
	}

	return allErrs
}

// Merge returns a new OptionsPSSB004 that is the result of merging other into the receiver.
// AcceptedPods slices are concatenated. If other is not *OptionsPSSB004, an error is returned.
func (o *OptionsPSSB004) Merge(other option.MergeableOption) (option.MergeableOption, error) {
	if option.IsNilValue(other) {
		return o, nil
	}

	otherOpts, err := option.AssertSameType[*OptionsPSSB004](other)
	if err != nil {
		return nil, err
	}

	merged := &OptionsPSSB004{
		AcceptedPods: make([]option.AcceptedNamespacedObject, 0, len(o.AcceptedPods)+len(otherOpts.AcceptedPods)),
	}
	merged.AcceptedPods = append(merged.AcceptedPods, o.AcceptedPods...)
	merged.AcceptedPods = append(merged.AcceptedPods, otherOpts.AcceptedPods...)

	return merged, nil
}

// Run implements [rule.Rule].
func (r *RulePSSB004) Run(ctx context.Context) (rule.RuleResult, error) {
	const (
		disallowedCapabilitiesFailMessage = "Pod has a container that adds a disallowed capability."
		nonDefaultFormatWarningMessage    = "Pod has a container that adds an allowed capability using the non-canonical CAP_ prefix."
	)

	var (
		checkResults []rule.CheckResult

		// baselineAllowedCapabilities is the set of capabilities allowed to be added
		// by the Pod Security Standards baseline profile, in the Kubernetes format
		// (upper case, without the "CAP_" prefix).
		// ref: https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline
		baselineAllowedCapabilities = sets.New(
			"AUDIT_WRITE",
			"CHOWN",
			"DAC_OVERRIDE",
			"FOWNER",
			"FSETID",
			"KILL",
			"MKNOD",
			"NET_BIND_SERVICE",
			"SETFCAP",
			"SETGID",
			"SETPCAP",
			"SETUID",
			"SYS_CHROOT",
		)

		// getDisallowedCapabilities returns the added capabilities that are not in the baseline allowed set,
		// and separately the allowed capabilities that are written with the "CAP_" prefix.
		getDisallowedCapabilities = func(sc *corev1.SecurityContext) (disallowed, nonDefaultFormat []corev1.Capability) {
			if sc == nil || sc.Capabilities == nil {
				return nil, nil
			}

			for _, c := range sc.Capabilities.Add {
				if baselineAllowedCapabilities.Has(string(c)) {
					continue
				}

				if trimmed, found := strings.CutPrefix(string(c), "CAP_"); found && baselineAllowedCapabilities.Has(trimmed) {
					nonDefaultFormat = append(nonDefaultFormat, c)
					continue
				}

				disallowed = append(disallowed, c)
			}

			return disallowed, nonDefaultFormat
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
			failedPodCheckResults  []rule.CheckResult
			warningPodCheckResults []rule.CheckResult
			podTarget              = kubeutils.TargetWithPod(rule.NewTarget(), pod, replicaSets)
		)

		for _, c := range slices.Concat(pod.Spec.Containers, pod.Spec.InitContainers) {
			disallowed, nonDefaultFormat := getDisallowedCapabilities(c.SecurityContext)
			for _, capability := range disallowed {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(disallowedCapabilitiesFailMessage, podTarget.With("container", c.Name, "capability", string(capability))))
			}
			for _, capability := range nonDefaultFormat {
				warningPodCheckResults = append(warningPodCheckResults, rule.WarningCheckResult(nonDefaultFormatWarningMessage, podTarget.With("container", c.Name, "capability", string(capability))))
			}
		}

		for _, c := range pod.Spec.EphemeralContainers {
			disallowed, nonDefaultFormat := getDisallowedCapabilities(c.SecurityContext)
			for _, capability := range disallowed {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(disallowedCapabilitiesFailMessage, podTarget.With("container", c.Name, "capability", string(capability))))
			}
			for _, capability := range nonDefaultFormat {
				warningPodCheckResults = append(warningPodCheckResults, rule.WarningCheckResult(nonDefaultFormatWarningMessage, podTarget.With("container", c.Name, "capability", string(capability))))
			}
		}

		if len(failedPodCheckResults) == 0 && len(warningPodCheckResults) == 0 {
			checkResults = append(checkResults, rule.PassedCheckResult("Pod does not have containers that add disallowed capabilities.", podTarget))
			continue
		}

		accepted, justification, err := r.accepted(pod.Labels, namespaces[pod.Namespace].Labels)
		if err != nil {
			return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget())), nil
		}

		if accepted {
			msg := cmp.Or(justification, "Pod accepted to have containers that add disallowed capabilities.")
			checkResults = append(checkResults, rule.AcceptedCheckResult(msg, podTarget))
			continue
		}

		checkResults = append(checkResults, warningPodCheckResults...)
		checkResults = append(checkResults, failedPodCheckResults...)
	}

	return rule.Result(r, checkResults...), nil
}

func (r *RulePSSB004) accepted(podLabels, namespaceLabels map[string]string) (bool, string, error) {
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
