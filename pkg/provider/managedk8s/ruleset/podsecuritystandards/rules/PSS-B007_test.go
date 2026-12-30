// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/gardener/diki/pkg/provider/managedk8s/ruleset/podsecuritystandards/rules"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
	"github.com/gardener/diki/pkg/shared/kubernetes/option/mergetest"
)

var _ = Describe("#PSS-B007", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		httpGetHostProbe   = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Host: "1.2.3.4"}}}
		tcpSocketHostProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Host: "1.2.3.4"}}}
		acceptedOptions    = rules.OptionsPSSB007{
			AcceptedPods: []option.AcceptedNamespacedObject{
				{
					NamespacedObjectSelector: option.NamespacedObjectSelector{
						LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
					},
					Justification: "host probes are accepted",
				},
			},
		}
	)

	BeforeEach(func() {
		fakeClient = fakeclient.NewClientBuilder().Build()
		namespace = &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   namespaceName,
				Labels: map[string]string{"foo": "bar"},
			},
		}
		plainPod = &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "foo",
				Namespace: namespaceName,
				Labels:    map[string]string{"foo": "bar"},
			},
			Spec: corev1.PodSpec{
				Containers:     []corev1.Container{{Name: "test"}},
				InitContainers: []corev1.Container{{Name: "initTest"}},
				EphemeralContainers: []corev1.EphemeralContainer{
					{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "ephemeralTest"}},
				},
			},
		}
	})

	It("should pass when no pods are present for evaluation", func() {
		r := &rules.RulePSSB007{Client: fakeClient, Options: &rules.OptionsPSSB007{}}
		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())}))
	})

	DescribeTable("Run cases",
		func(livenessProbe, readinessProbe, startupProbe *corev1.Probe, lifecycle *corev1.Lifecycle, options rules.OptionsPSSB007, expectedResult rule.CheckResult) {
			r := &rules.RulePSSB007{Client: fakeClient, Options: &options}
			pod := plainPod.DeepCopy()
			pod.Spec.Containers[0].LivenessProbe = livenessProbe
			pod.Spec.Containers[0].ReadinessProbe = readinessProbe
			pod.Spec.Containers[0].StartupProbe = startupProbe
			pod.Spec.Containers[0].Lifecycle = lifecycle

			Expect(fakeClient.Create(ctx, pod)).To(Succeed())
			Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

			ruleResult, err := r.Run(ctx)
			Expect(err).ToNot(HaveOccurred())
			Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{expectedResult}))
		},

		Entry("should pass when no probes or lifecycle hooks are set",
			nil, nil, nil, nil, rules.OptionsPSSB007{},
			rule.PassedCheckResult("Pod does not have the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when probes do not set a host",
			&corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/healthz"}}},
			&corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{}}},
			&corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"true"}}}},
			nil, rules.OptionsPSSB007{},
			rule.PassedCheckResult("Pod does not have the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when lifecycle hooks are empty",
			nil, nil, nil, &corev1.Lifecycle{}, rules.OptionsPSSB007{},
			rule.PassedCheckResult("Pod does not have the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when lifecycle hooks do not set a host",
			nil, nil, nil, &corev1.Lifecycle{
				PostStart: &corev1.LifecycleHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/start"}},
				PreStop:   &corev1.LifecycleHandler{TCPSocket: &corev1.TCPSocketAction{}},
			}, rules.OptionsPSSB007{},
			rule.PassedCheckResult("Pod does not have the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when a livenessProbe sets an httpGet host",
			httpGetHostProbe, nil, nil, nil, rules.OptionsPSSB007{},
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "handler", "livenessProbe.httpGet", "host", "1.2.3.4")),
		),
		Entry("should fail when a readinessProbe sets a tcpSocket host",
			nil, tcpSocketHostProbe, nil, nil, rules.OptionsPSSB007{},
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "handler", "readinessProbe.tcpSocket", "host", "1.2.3.4")),
		),
		Entry("should fail when a startupProbe sets an httpGet host",
			nil, nil, httpGetHostProbe, nil, rules.OptionsPSSB007{},
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "handler", "startupProbe.httpGet", "host", "1.2.3.4")),
		),
		Entry("should fail when a postStart hook sets an httpGet host",
			nil, nil, nil, &corev1.Lifecycle{
				PostStart: &corev1.LifecycleHandler{HTTPGet: &corev1.HTTPGetAction{Host: "1.2.3.4"}},
			}, rules.OptionsPSSB007{},
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "handler", "lifecycle.postStart.httpGet", "host", "1.2.3.4")),
		),
		Entry("should fail when a preStop hook sets a tcpSocket host",
			nil, nil, nil, &corev1.Lifecycle{
				PreStop: &corev1.LifecycleHandler{TCPSocket: &corev1.TCPSocketAction{Host: "1.2.3.4"}},
			}, rules.OptionsPSSB007{},
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "handler", "lifecycle.preStop.tcpSocket", "host", "1.2.3.4")),
		),
		Entry("should accept a violation with a custom justification when the pod is accept-listed",
			httpGetHostProbe, nil, nil, nil, acceptedOptions,
			rule.AcceptedCheckResult("host probes are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should accept a violation with the default justification when none is configured",
			httpGetHostProbe, nil, nil, nil, rules.OptionsPSSB007{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						},
					},
				},
			},
			rule.AcceptedCheckResult("Pod accepted to have the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass an accept-listed pod that has no violation",
			nil, nil, nil, nil, acceptedOptions,
			rule.PassedCheckResult("Pod does not have the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
	)

	DescribeTable("Run cases for init and ephemeral containers",
		func(initContainerProbe, ephemeralContainerProbe *corev1.Probe, expectedResult rule.CheckResult) {
			r := &rules.RulePSSB007{Client: fakeClient, Options: &rules.OptionsPSSB007{}}
			pod := plainPod.DeepCopy()
			pod.Spec.InitContainers[0].LivenessProbe = initContainerProbe
			pod.Spec.EphemeralContainers[0].LivenessProbe = ephemeralContainerProbe

			Expect(fakeClient.Create(ctx, pod)).To(Succeed())
			Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

			ruleResult, err := r.Run(ctx)
			Expect(err).ToNot(HaveOccurred())
			Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{expectedResult}))
		},

		Entry("should fail when an initContainer sets a host",
			httpGetHostProbe, nil,
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "handler", "livenessProbe.httpGet", "host", "1.2.3.4")),
		),
		Entry("should fail when an ephemeralContainer sets a host",
			nil, httpGetHostProbe,
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "ephemeralTest", "handler", "livenessProbe.httpGet", "host", "1.2.3.4")),
		),
	)

	It("should return one result per handler when a container sets multiple hosts", func() {
		r := &rules.RulePSSB007{Client: fakeClient, Options: &rules.OptionsPSSB007{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].LivenessProbe = httpGetHostProbe
		pod.Spec.Containers[0].ReadinessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/healthz"}}}
		pod.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{
			PreStop: &corev1.LifecycleHandler{TCPSocket: &corev1.TCPSocketAction{Host: "5.6.7.8"}},
		}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "handler", "livenessProbe.httpGet", "host", "1.2.3.4")),
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "handler", "lifecycle.preStop.tcpSocket", "host", "5.6.7.8")),
		}))
	})

	It("should return one result per violation when multiple containers set hosts", func() {
		r := &rules.RulePSSB007{Client: fakeClient, Options: &rules.OptionsPSSB007{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].StartupProbe = tcpSocketHostProbe
		pod.Spec.InitContainers[0].LivenessProbe = httpGetHostProbe

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "handler", "startupProbe.tcpSocket", "host", "1.2.3.4")),
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "handler", "livenessProbe.httpGet", "host", "1.2.3.4")),
		}))
	})

	It("should collapse to a single pod-level Accepted result when an accepted pod has multiple violations", func() {
		r := &rules.RulePSSB007{Client: fakeClient, Options: &acceptedOptions}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].LivenessProbe = httpGetHostProbe
		pod.Spec.Containers[0].ReadinessProbe = tcpSocketHostProbe
		pod.Spec.InitContainers[0].LivenessProbe = httpGetHostProbe
		pod.Spec.EphemeralContainers[0].Lifecycle = &corev1.Lifecycle{
			PostStart: &corev1.LifecycleHandler{HTTPGet: &corev1.HTTPGetAction{Host: "1.2.3.4"}},
		}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("host probes are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RulePSSB007{Client: fakeClient, Options: &rules.OptionsPSSB007{}}

		replicaSet := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "foo",
				Namespace: namespaceName,
				UID:       "1",
				OwnerReferences: []metav1.OwnerReference{
					{APIVersion: "apps/v1", Kind: "Deployment", Name: "foo"},
				},
			},
		}
		Expect(fakeClient.Create(ctx, replicaSet)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		pod1 := plainPod.DeepCopy()
		pod1.Name = "foo-bar"
		pod1.Spec.Containers[0].LivenessProbe = httpGetHostProbe
		pod1.OwnerReferences = []metav1.OwnerReference{
			{UID: "1", APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ReplicaSet"},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.Containers[0].LivenessProbe = httpGetHostProbe
		pod2.OwnerReferences = []metav1.OwnerReference{
			{UID: "2", APIVersion: "apps/v1", Kind: "DaemonSet", Name: "bar"},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo", "container", "test", "handler", "livenessProbe.httpGet", "host", "1.2.3.4")),
			rule.FailedCheckResult("Pod has the ability to use host probes or lifecycle hooks.", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo", "container", "test", "handler", "livenessProbe.httpGet", "host", "1.2.3.4")),
		}))
	})

	Describe("#Merge OptionsPSSB007", func() {
		It("should merge two OptionsPSSB007 by appending AcceptedPods", func() {
			base := &rules.OptionsPSSB007{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
			}
			override := &rules.OptionsPSSB007{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "override"}},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB007)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override"))
		})

		It("should handle merging two empty OptionsPSSB007", func() {
			merged, err := (&rules.OptionsPSSB007{}).Merge(&rules.OptionsPSSB007{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB007)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSB007{
			AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSB007{}, &option.ClusterObjectSelector{})
	})
})
