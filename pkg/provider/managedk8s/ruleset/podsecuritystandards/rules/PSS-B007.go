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
	_ rule.Rule              = &RulePSSB007{}
	_ rule.Severity          = &RulePSSB007{}
	_ option.Option          = &OptionsPSSB007{}
	_ option.MergeableOption = &OptionsPSSB007{}
)

type RulePSSB007 struct {
	Client  client.Client
	Options *OptionsPSSB007
}

type OptionsPSSB007 struct {
	AcceptedPods []option.AcceptedNamespacedObject `json:"acceptedPods" yaml:"acceptedPods"`
}

// Validate validates that option configurations are correctly defined.
func (o OptionsPSSB007) Validate(fldPath *field.Path) field.ErrorList {
	var allErrs field.ErrorList

	acceptedPodsPath := fldPath.Child("acceptedPods")

	for pIdx, p := range o.AcceptedPods {
		allErrs = append(allErrs, p.Validate(acceptedPodsPath.Index(pIdx))...)
	}

	return allErrs
}

// Merge returns a new OptionsPSSB007 that is the result of merging other into the receiver.
// AcceptedPods slices are concatenated. If other is not *OptionsPSSB007, an error is returned.
func (o *OptionsPSSB007) Merge(other option.MergeableOption) (option.MergeableOption, error) {
	if option.IsNilValue(other) {
		return o, nil
	}

	otherOpts, err := option.AssertSameType[*OptionsPSSB007](other)
	if err != nil {
		return nil, err
	}

	merged := &OptionsPSSB007{
		AcceptedPods: make([]option.AcceptedNamespacedObject, 0, len(o.AcceptedPods)+len(otherOpts.AcceptedPods)),
	}
	merged.AcceptedPods = append(merged.AcceptedPods, o.AcceptedPods...)
	merged.AcceptedPods = append(merged.AcceptedPods, otherOpts.AcceptedPods...)

	return merged, nil
}

func (r *RulePSSB007) ID() string {
	return "PSS-B007"
}

func (r *RulePSSB007) Name() string {
	return "Host Probes / Lifecycle Hooks"
}

func (r *RulePSSB007) Severity() rule.SeverityLevel {
	return rule.SeverityMedium
}

// Run implements [rule.Rule].
func (r *RulePSSB007) Run(ctx context.Context) (rule.RuleResult, error) {
	const hostProbeFailMessage = "Pod has the ability to use host probes or lifecycle hooks."

	type handlerHost struct {
		handler string
		host    string
	}

	var (
		checkResults []rule.CheckResult

		// getHandlerHosts returns every probe and lifecycle hook handler that sets a host, together with that host.
		getHandlerHosts = func(livenessProbe, readinessProbe, startupProbe *corev1.Probe, lifecycle *corev1.Lifecycle) []handlerHost {
			var handlerHosts []handlerHost

			appendHosts := func(handler string, httpGet *corev1.HTTPGetAction, tcpSocket *corev1.TCPSocketAction) {
				if httpGet != nil && httpGet.Host != "" {
					handlerHosts = append(handlerHosts, handlerHost{handler: handler + ".httpGet", host: httpGet.Host})
				}
				if tcpSocket != nil && tcpSocket.Host != "" {
					handlerHosts = append(handlerHosts, handlerHost{handler: handler + ".tcpSocket", host: tcpSocket.Host})
				}
			}

			for _, p := range []struct {
				name  string
				probe *corev1.Probe
			}{
				{"livenessProbe", livenessProbe},
				{"readinessProbe", readinessProbe},
				{"startupProbe", startupProbe},
			} {
				if p.probe != nil {
					appendHosts(p.name, p.probe.HTTPGet, p.probe.TCPSocket)
				}
			}

			if lifecycle != nil {
				if lifecycle.PostStart != nil {
					appendHosts("lifecycle.postStart", lifecycle.PostStart.HTTPGet, lifecycle.PostStart.TCPSocket)
				}
				if lifecycle.PreStop != nil {
					appendHosts("lifecycle.preStop", lifecycle.PreStop.HTTPGet, lifecycle.PreStop.TCPSocket)
				}
			}

			return handlerHosts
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
			for _, h := range getHandlerHosts(c.LivenessProbe, c.ReadinessProbe, c.StartupProbe, c.Lifecycle) {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(hostProbeFailMessage, podTarget.With("container", c.Name, "handler", h.handler, "host", h.host)))
			}
		}

		for _, c := range pod.Spec.EphemeralContainers {
			for _, h := range getHandlerHosts(c.LivenessProbe, c.ReadinessProbe, c.StartupProbe, c.Lifecycle) {
				failedPodCheckResults = append(failedPodCheckResults, rule.FailedCheckResult(hostProbeFailMessage, podTarget.With("container", c.Name, "handler", h.handler, "host", h.host)))
			}
		}

		if len(failedPodCheckResults) == 0 {
			checkResults = append(checkResults, rule.PassedCheckResult("Pod does not have the ability to use host probes or lifecycle hooks.", podTarget))
			continue
		}

		accepted, justification, err := r.accepted(pod.Labels, namespaces[pod.Namespace].Labels)
		if err != nil {
			return rule.Result(r, rule.ErroredCheckResult(err.Error(), rule.NewTarget())), nil
		}

		if accepted {
			msg := cmp.Or(justification, "Pod accepted to have the ability to use host probes or lifecycle hooks.")
			checkResults = append(checkResults, rule.AcceptedCheckResult(msg, podTarget))
			continue
		}

		checkResults = append(checkResults, failedPodCheckResults...)
	}

	return rule.Result(r, checkResults...), nil
}

func (r *RulePSSB007) accepted(podLabels, namespaceLabels map[string]string) (bool, string, error) {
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
