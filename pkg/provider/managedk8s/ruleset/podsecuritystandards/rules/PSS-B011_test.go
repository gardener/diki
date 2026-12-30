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

var _ = Describe("#PSS-B011", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		unconfinedSC    = &corev1.SecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}}
		unconfinedPodSC = &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}}
		acceptedOptions = rules.OptionsPSSB011{
			AcceptedPods: []option.AcceptedNamespacedObject{
				{
					NamespacedObjectSelector: option.NamespacedObjectSelector{
						LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
					},
					Justification: "Unconfined seccomp profile is accepted",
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
		r := &rules.RulePSSB011{Client: fakeClient, Options: &rules.OptionsPSSB011{}}
		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())}))
	})

	DescribeTable("Run cases",
		func(podSC *corev1.PodSecurityContext, containerSC, initContainerSC, ephemeralContainerSC *corev1.SecurityContext, options rules.OptionsPSSB011, expectedResult rule.CheckResult) {
			r := &rules.RulePSSB011{Client: fakeClient, Options: &options}
			pod := plainPod.DeepCopy()
			pod.Spec.SecurityContext = podSC
			pod.Spec.Containers[0].SecurityContext = containerSC
			pod.Spec.InitContainers[0].SecurityContext = initContainerSC
			pod.Spec.EphemeralContainers[0].SecurityContext = ephemeralContainerSC

			Expect(fakeClient.Create(ctx, pod)).To(Succeed())
			Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

			ruleResult, err := r.Run(ctx)
			Expect(err).ToNot(HaveOccurred())
			Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{expectedResult}))
		},

		Entry("should pass when no seccomp profile is set",
			nil, nil, nil, nil, rules.OptionsPSSB011{},
			rule.PassedCheckResult("Pod does not have the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when security contexts are empty",
			&corev1.PodSecurityContext{}, &corev1.SecurityContext{}, &corev1.SecurityContext{}, &corev1.SecurityContext{}, rules.OptionsPSSB011{},
			rule.PassedCheckResult("Pod does not have the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when seccomp profiles are RuntimeDefault or Localhost",
			&corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
			&corev1.SecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeLocalhost, LocalhostProfile: new("profile.json")}},
			nil, nil, rules.OptionsPSSB011{},
			rule.PassedCheckResult("Pod does not have the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when the pod-level seccomp profile is Unconfined",
			unconfinedPodSC, nil, nil, nil, rules.OptionsPSSB011{},
			rule.FailedCheckResult("Pod has the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "seccompProfile", "Unconfined")),
		),
		Entry("should fail when a container seccomp profile is Unconfined",
			nil, unconfinedSC, nil, nil, rules.OptionsPSSB011{},
			rule.FailedCheckResult("Pod has the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "seccompProfile", "Unconfined")),
		),
		Entry("should fail when an initContainer seccomp profile is Unconfined",
			nil, nil, unconfinedSC, nil, rules.OptionsPSSB011{},
			rule.FailedCheckResult("Pod has the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "seccompProfile", "Unconfined")),
		),
		Entry("should fail when an ephemeralContainer seccomp profile is Unconfined",
			nil, nil, nil, unconfinedSC, rules.OptionsPSSB011{},
			rule.FailedCheckResult("Pod has the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "ephemeralTest", "seccompProfile", "Unconfined")),
		),
		Entry("should fail on the container even when the pod-level seccomp profile is RuntimeDefault",
			&corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}}, unconfinedSC, nil, nil, rules.OptionsPSSB011{},
			rule.FailedCheckResult("Pod has the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "seccompProfile", "Unconfined")),
		),
		Entry("should accept a violation with a custom justification when the pod is accept-listed",
			nil, unconfinedSC, nil, nil, acceptedOptions,
			rule.AcceptedCheckResult("Unconfined seccomp profile is accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should accept a violation with the default justification when none is configured",
			nil, unconfinedSC, nil, nil, rules.OptionsPSSB011{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						},
					},
				},
			},
			rule.AcceptedCheckResult("Pod accepted to have the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass an accept-listed pod that has no violation",
			nil, nil, nil, nil, acceptedOptions,
			rule.PassedCheckResult("Pod does not have the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
	)

	It("should return one result per violation when the pod and containers violate", func() {
		r := &rules.RulePSSB011{Client: fakeClient, Options: &rules.OptionsPSSB011{}}
		pod := plainPod.DeepCopy()
		pod.Spec.SecurityContext = unconfinedPodSC
		pod.Spec.Containers[0].SecurityContext = unconfinedSC
		pod.Spec.InitContainers[0].SecurityContext = unconfinedSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "seccompProfile", "Unconfined")),
			rule.FailedCheckResult("Pod has the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "seccompProfile", "Unconfined")),
			rule.FailedCheckResult("Pod has the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "seccompProfile", "Unconfined")),
		}))
	})

	It("should collapse to a single pod-level Accepted result when an accepted pod has multiple violations", func() {
		r := &rules.RulePSSB011{Client: fakeClient, Options: &acceptedOptions}
		pod := plainPod.DeepCopy()
		pod.Spec.SecurityContext = unconfinedPodSC
		pod.Spec.Containers[0].SecurityContext = unconfinedSC
		pod.Spec.InitContainers[0].SecurityContext = unconfinedSC
		pod.Spec.EphemeralContainers[0].SecurityContext = unconfinedSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("Unconfined seccomp profile is accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RulePSSB011{Client: fakeClient, Options: &rules.OptionsPSSB011{}}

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
		pod1.Spec.Containers[0].SecurityContext = unconfinedSC
		pod1.OwnerReferences = []metav1.OwnerReference{
			{UID: "1", APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ReplicaSet"},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.Containers[0].SecurityContext = unconfinedSC
		pod2.OwnerReferences = []metav1.OwnerReference{
			{UID: "2", APIVersion: "apps/v1", Kind: "DaemonSet", Name: "bar"},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo", "container", "test", "seccompProfile", "Unconfined")),
			rule.FailedCheckResult("Pod has the ability to use the Unconfined seccomp profile.", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo", "container", "test", "seccompProfile", "Unconfined")),
		}))
	})

	Describe("#Merge OptionsPSSB011", func() {
		It("should merge two OptionsPSSB011 by appending AcceptedPods", func() {
			base := &rules.OptionsPSSB011{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
			}
			override := &rules.OptionsPSSB011{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "override"}},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB011)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override"))
		})

		It("should handle merging two empty OptionsPSSB011", func() {
			merged, err := (&rules.OptionsPSSB011{}).Merge(&rules.OptionsPSSB011{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB011)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSB011{
			AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSB011{}, &option.ClusterObjectSelector{})
	})
})
