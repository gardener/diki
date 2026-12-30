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

var _ = Describe("#PSS-B010", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		unmaskProcMount  = corev1.UnmaskedProcMount
		defaultProcMount = corev1.DefaultProcMount
		unmaskSC         = &corev1.SecurityContext{ProcMount: &unmaskProcMount}
		acceptedOptions  = rules.OptionsPSSB010{
			AcceptedPods: []option.AcceptedNamespacedObject{
				{
					NamespacedObjectSelector: option.NamespacedObjectSelector{
						LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
					},
					Justification: "/proc mount type is accepted",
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
		r := &rules.RulePSSB010{Client: fakeClient, Options: &rules.OptionsPSSB010{}}
		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())}))
	})

	DescribeTable("Run cases",
		func(containerSC, initContainerSC, ephemeralContainerSC *corev1.SecurityContext, options rules.OptionsPSSB010, expectedResult rule.CheckResult) {
			r := &rules.RulePSSB010{Client: fakeClient, Options: &options}
			pod := plainPod.DeepCopy()
			pod.Spec.Containers[0].SecurityContext = containerSC
			pod.Spec.InitContainers[0].SecurityContext = initContainerSC
			pod.Spec.EphemeralContainers[0].SecurityContext = ephemeralContainerSC

			Expect(fakeClient.Create(ctx, pod)).To(Succeed())
			Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

			ruleResult, err := r.Run(ctx)
			Expect(err).ToNot(HaveOccurred())
			Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{expectedResult}))
		},

		Entry("should pass when no security context is set",
			nil, nil, nil, rules.OptionsPSSB010{},
			rule.PassedCheckResult("Pod does not have the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when security context has no ProcMount set",
			&corev1.SecurityContext{}, nil, nil, rules.OptionsPSSB010{},
			rule.PassedCheckResult("Pod does not have the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when ProcMount is explicitly set to Default",
			&corev1.SecurityContext{ProcMount: &defaultProcMount}, nil, nil, rules.OptionsPSSB010{},
			rule.PassedCheckResult("Pod does not have the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when a container uses Unmasked ProcMount",
			unmaskSC, nil, nil, rules.OptionsPSSB010{},
			rule.FailedCheckResult("Pod has the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "procMount", "Unmasked")),
		),
		Entry("should fail when an initContainer uses Unmasked ProcMount",
			nil, unmaskSC, nil, rules.OptionsPSSB010{},
			rule.FailedCheckResult("Pod has the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "procMount", "Unmasked")),
		),
		Entry("should fail when an ephemeralContainer uses Unmasked ProcMount",
			nil, nil, unmaskSC, rules.OptionsPSSB010{},
			rule.FailedCheckResult("Pod has the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "ephemeralTest", "procMount", "Unmasked")),
		),
		Entry("should accept a violation with a custom justification when the pod is accept-listed",
			unmaskSC, nil, nil, acceptedOptions,
			rule.AcceptedCheckResult("/proc mount type is accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should accept a violation with the default justification when none is configured",
			unmaskSC, nil, nil, rules.OptionsPSSB010{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						},
					},
				},
			},
			rule.AcceptedCheckResult("Pod accepted to have the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass an accept-listed pod that has no violation",
			nil, nil, nil, acceptedOptions,
			rule.PassedCheckResult("Pod does not have the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
	)

	It("should return one result per violation when multiple containers violate", func() {
		r := &rules.RulePSSB010{Client: fakeClient, Options: &rules.OptionsPSSB010{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = unmaskSC
		pod.Spec.InitContainers[0].SecurityContext = unmaskSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "procMount", "Unmasked")),
			rule.FailedCheckResult("Pod has the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "procMount", "Unmasked")),
		}))
	})

	It("should collapse to a single pod-level Accepted result when an accepted pod has multiple violations", func() {
		r := &rules.RulePSSB010{Client: fakeClient, Options: &acceptedOptions}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = unmaskSC
		pod.Spec.InitContainers[0].SecurityContext = unmaskSC
		pod.Spec.EphemeralContainers[0].SecurityContext = unmaskSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("/proc mount type is accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RulePSSB010{Client: fakeClient, Options: &rules.OptionsPSSB010{}}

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
		pod1.Spec.Containers[0].SecurityContext = unmaskSC
		pod1.OwnerReferences = []metav1.OwnerReference{
			{UID: "1", APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ReplicaSet"},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.Containers[0].SecurityContext = unmaskSC
		pod2.OwnerReferences = []metav1.OwnerReference{
			{UID: "2", APIVersion: "apps/v1", Kind: "DaemonSet", Name: "bar"},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo", "container", "test", "procMount", "Unmasked")),
			rule.FailedCheckResult("Pod has the ability to use a non-default /proc mount type.", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo", "container", "test", "procMount", "Unmasked")),
		}))
	})

	Describe("#Merge OptionsPSSB010", func() {
		It("should merge two OptionsPSSB010 by appending AcceptedPods", func() {
			base := &rules.OptionsPSSB010{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
			}
			override := &rules.OptionsPSSB010{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "override"}},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB010)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override"))
		})

		It("should handle merging two empty OptionsPSSB010", func() {
			merged, err := (&rules.OptionsPSSB010{}).Merge(&rules.OptionsPSSB010{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB010)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSB010{
			AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSB010{}, &option.ClusterObjectSelector{})
	})
})
