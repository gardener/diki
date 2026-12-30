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
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"

	kubeutils "github.com/gardener/diki/pkg/kubernetes/utils"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
)

var (
	_ rule.Rule              = &RulePSSB008{}
	_ rule.Severity          = &RulePSSB008{}
	_ option.Option          = &OptionsPSSB008{}
	_ option.MergeableOption = &OptionsPSSB008{}
)

type RulePSSB008 struct {
	Client  client.Client
	Options *OptionsPSSB008
}

type OptionsPSSB008 struct {
	AcceptedPods []option.AcceptedNamespacedObject `json:"acceptedPods" yaml:"acceptedPods"`
}

// Validate validates that option configurations are correctly defined.
func (o OptionsPSSB008) Validate(fldPath *field.Path) field.ErrorList {
	var allErrs field.ErrorList

	acceptedPodsPath := fldPath.Child("acceptedPods")

	for pIdx, p := range o.AcceptedPods {
		allErrs = append(allErrs, p.Validate(acceptedPodsPath.Index(pIdx))...)
	}

	return allErrs
}

// Merge returns a new OptionsPSSB008 that is the result of merging other into the receiver.
// AcceptedPods slices are concatenated. If other is not *OptionsPSSB008, an error is returned.
func (o *OptionsPSSB008) Merge(other option.MergeableOption) (option.MergeableOption, error) {
	if option.IsNilValue(other) {
		return o, nil
	}

	otherOpts, err := option.AssertSameType[*OptionsPSSB008](other)
	if err != nil {
		return nil, err
	}

	merged := &OptionsPSSB008{
		AcceptedPods: make([]option.AcceptedNamespacedObject, 0, len(o.AcceptedPods)+len(otherOpts.AcceptedPods)),
	}
	merged.AcceptedPods = append(merged.AcceptedPods, o.AcceptedPods...)
	merged.AcceptedPods = append(merged.AcceptedPods, otherOpts.AcceptedPods...)

	return merged, nil
}

func (r *RulePSSB008) ID() string {
	return "PSS-B008"
}

func (r *RulePSSB008) Name() string {
	return "AppArmor"
}

func (r *RulePSSB008) Severity() rule.SeverityLevel {
	return rule.SeverityMedium
}

// Run implements [rule.Rule].
func (r *RulePSSB008) Run(ctx context.Context) (rule.RuleResult, error) {
	const (
		appArmorFailMessage      = "Pod has the ability to use disallowed AppArmor profiles."
		appArmorAnnotationPrefix = "container.apparmor.security.beta.kubernetes.io/"
	)

	var (
		checkResults []rule.CheckResult

		// isDisallowedAppArmorProfile reports whether the profile overrides the default with a type other than RuntimeDefault or Localhost.
		isDisallowedAppArmorProfile = func(appArmorProfile *corev1.AppArmorProfile) bool {
			return appArmorProfile != nil &&
				appArmorProfile.Type != corev1.AppArmorProfileTypeRuntimeDefault &&
				appArmorProfile.Type != corev1.AppArmorProfileTypeLocalhost
		}

		// isDisallowedAppArmorAnnotation reports whether the annotation value is anything other than runtime/default or localhost/*.
		isDisallowedAppArmorAnnotation = func(value string) bool {
			return value != "runtime/default" && !strings.HasPrefix(value, "localhost/")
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

		if pod.Spec.SecurityContext != nil && isDisallowedAppArmorProfile(pod.Spec.SecurityContext.AppArmorProfile) {
			failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(appArmorFailMessage, podTarget.With("appArmorProfile", string(pod.Spec.SecurityContext.AppArmorProfile.Type))))
		}

		for _, c := range slices.Concat(pod.Spec.Containers, pod.Spec.InitContainers) {
			if c.SecurityContext != nil && isDisallowedAppArmorProfile(c.SecurityContext.AppArmorProfile) {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(appArmorFailMessage, podTarget.With("container", c.Name, "appArmorProfile", string(c.SecurityContext.AppArmorProfile.Type))))
			}
			if value, ok := pod.Annotations[appArmorAnnotationPrefix+c.Name]; ok && isDisallowedAppArmorAnnotation(value) {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(appArmorFailMessage, podTarget.With("container", c.Name, "appArmorAnnotation", value)))
			}
		}

		for _, c := range pod.Spec.EphemeralContainers {
			if c.SecurityContext != nil && isDisallowedAppArmorProfile(c.SecurityContext.AppArmorProfile) {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(appArmorFailMessage, podTarget.With("container", c.Name, "appArmorProfile", string(c.SecurityContext.AppArmorProfile.Type))))
			}
			if value, ok := pod.Annotations[appArmorAnnotationPrefix+c.Name]; ok && isDisallowedAppArmorAnnotation(value) {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(appArmorFailMessage, podTarget.With("container", c.Name, "appArmorAnnotation", value)))
			}
		}

		if len(failedPodCheckResults) == 0 {
			checkResults = append(checkResults, rule.PassedCheckResult("Pod does not have the ability to use disallowed AppArmor profiles.", podTarget))
			continue
		}

		accepted, justification, err := r.accepted(pod.Labels, namespaces[pod.Namespace].Labels)
		if err != nil {
			return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget())), nil
		}

		if accepted {
			msg := cmp.Or(justification, "Pod accepted to have the ability to use disallowed AppArmor profiles.")
			checkResults = append(checkResults, rule.AcceptedCheckResult(msg, podTarget))
			continue
		}

		checkResults = append(checkResults, failedPodCheckResults...)
	}

	return rule.Result(r, checkResults...), nil
}

func (r *RulePSSB008) accepted(podLabels, namespaceLabels map[string]string) (bool, string, error) {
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
