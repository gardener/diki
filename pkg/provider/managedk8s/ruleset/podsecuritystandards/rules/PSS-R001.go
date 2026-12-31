// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"reflect"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gardener/diki/pkg/internal/utils"
	kubepod "github.com/gardener/diki/pkg/kubernetes/pod"
	kubeutils "github.com/gardener/diki/pkg/kubernetes/utils"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
)

var (
	_ rule.Rule              = &RulePSSR001{}
	_ rule.Severity          = &RulePSSR001{}
	_ option.Option          = &OptionsPSSR001{}
	_ option.MergeableOption = &OptionsPSSR001{}
)

type RulePSSR001 struct {
	Client  client.Client
	Options *OptionsPSSR001
}

type OptionsPSSR001 struct {
	AcceptedPods []option.AcceptedPodVolumes `json:"acceptedPods" yaml:"acceptedPods"`
}

// Validate validates that option configurations are correctly defined.
func (o OptionsPSSR001) Validate(fldPath *field.Path) field.ErrorList {
	var allErrs field.ErrorList

	acceptedPodsPath := fldPath.Child("acceptedPods")

	for pIdx, p := range o.AcceptedPods {
		allErrs = append(allErrs, p.Validate(acceptedPodsPath.Index(pIdx))...)
	}

	return allErrs
}

// Merge returns a new OptionsPSSR001 that is the result of merging other into the receiver.
// AcceptedPods slices are concatenated. If other is not *OptionsPSSR001, an error is returned.
func (o *OptionsPSSR001) Merge(other option.MergeableOption) (option.MergeableOption, error) {
	if option.IsNilValue(other) {
		return o, nil
	}

	otherOpts, err := option.AssertSameType[*OptionsPSSR001](other)
	if err != nil {
		return nil, err
	}

	merged := &OptionsPSSR001{
		AcceptedPods: make([]option.AcceptedPodVolumes, 0, len(o.AcceptedPods)+len(otherOpts.AcceptedPods)),
	}
	merged.AcceptedPods = append(merged.AcceptedPods, o.AcceptedPods...)
	merged.AcceptedPods = append(merged.AcceptedPods, otherOpts.AcceptedPods...)

	return merged, nil
}

func (r *RulePSSR001) ID() string {
	return "PSS-R001"
}

func (r *RulePSSR001) Name() string {
	return "Volume Types"
}

func (r *RulePSSR001) Severity() rule.SeverityLevel {
	return rule.SeverityMedium
}

// Run implements [rule.Rule].
func (r *RulePSSR001) Run(ctx context.Context) (rule.RuleResult, error) {
	const volumeTypeFailMessage = "Pod has the ability to use disallowed volume types."

	var (
		checkResults []rule.CheckResult

		// isAllowedVolume reports whether the volume sets one of the volume sources allowed by the Restricted policy.
		isAllowedVolume = func(volume corev1.Volume) bool {
			switch {
			case volume.ConfigMap != nil,
				volume.CSI != nil,
				volume.DownwardAPI != nil,
				volume.EmptyDir != nil,
				volume.Ephemeral != nil,
				volume.Image != nil,
				volume.PersistentVolumeClaim != nil,
				volume.Projected != nil,
				volume.Secret != nil:
				return true
			default:
				return false
			}
		}

		// getVolumeType returns the json name of the first volume source set on the volume, or "unknown" if none is set.
		// It is only used to populate the volumeType key of the volume target for reporting.
		getVolumeType = func(volume corev1.Volume) string {
			source := reflect.ValueOf(volume.VolumeSource)
			for i := range source.NumField() {
				if !source.Field(i).IsNil() {
					return strings.Split(source.Type().Field(i).Tag.Get("json"), ",")[0]
				}
			}
			return "unknown"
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
			violates                = false
			podTarget               = kubeutils.TargetWithPod(rule.NewTarget(), pod, replicaSets)
			dikiPrivilegedPodLabels = map[string]string{
				kubepod.LabelComplianceRoleKey: kubepod.LabelComplianceRolePrivPod,
			}
		)

		// Diki privileged pods require hostPath volumes. During execution, parallel diki rules might create pods.
		if utils.MatchLabels(pod.Labels, dikiPrivilegedPodLabels) {
			checkResults = append(checkResults, rule.SkippedCheckResult("Diki privileged pod requires hostPath volumes.", podTarget))
			continue
		}

		for _, volume := range pod.Spec.Volumes {
			if isAllowedVolume(volume) {
				continue
			}

			violates = true
			volumeTarget := podTarget.With("volume", volume.Name, "volumeType", getVolumeType(volume))

			accepted, justification, err := r.accepted(pod.Labels, namespaces[pod.Namespace].Labels, volume.Name)
			if err != nil {
				return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget())), nil
			}

			if accepted {
				msg := cmp.Or(justification, "Pod accepted to have the ability to use disallowed volume types.")
				checkResults = append(checkResults, rule.AcceptedCheckResult(msg, volumeTarget))
				continue
			}

			checkResults = append(checkResults, rule.FailedCheckResult(volumeTypeFailMessage, volumeTarget))
		}

		if !violates {
			checkResults = append(checkResults, rule.PassedCheckResult("Pod does not have the ability to use disallowed volume types.", podTarget))
		}
	}

	return rule.Result(r, checkResults...), nil
}

func (r *RulePSSR001) accepted(podLabels, namespaceLabels map[string]string, volumeName string) (bool, string, error) {
	if r.Options == nil {
		return false, "", nil
	}

	for _, acceptedPod := range r.Options.AcceptedPods {
		if matches, err := acceptedPod.Matches(podLabels, namespaceLabels, volumeName); err != nil {
			return false, "", err
		} else if matches {
			return true, acceptedPod.Justification, nil
		}
	}

	return false, "", nil
}
