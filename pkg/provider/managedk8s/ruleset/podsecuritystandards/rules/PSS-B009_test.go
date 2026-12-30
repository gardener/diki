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

var _ = Describe("#PSS-B009", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		seLinuxUserSC    = &corev1.SecurityContext{SELinuxOptions: &corev1.SELinuxOptions{User: "baduser"}}
		seLinuxRoleSC    = &corev1.SecurityContext{SELinuxOptions: &corev1.SELinuxOptions{Role: "badrole"}}
		seLinuxTypeSC    = &corev1.SecurityContext{SELinuxOptions: &corev1.SELinuxOptions{Type: "badtype"}}
		seLinuxUserPodSC = &corev1.PodSecurityContext{SELinuxOptions: &corev1.SELinuxOptions{User: "baduser"}}
		acceptedOptions  = rules.OptionsPSSB009{
			AcceptedPods: []option.AcceptedNamespacedObject{
				{
					NamespacedObjectSelector: option.NamespacedObjectSelector{
						LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
					},
					Justification: "SELinux options are accepted",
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
		r := &rules.RulePSSB009{Client: fakeClient, Options: &rules.OptionsPSSB009{}}
		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())}))
	})

	DescribeTable("Run cases",
		func(podSC *corev1.PodSecurityContext, containerSC, initContainerSC, ephemeralContainerSC *corev1.SecurityContext, options rules.OptionsPSSB009, expectedResult rule.CheckResult) {
			r := &rules.RulePSSB009{Client: fakeClient, Options: &options}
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

		Entry("should pass when no SELinux options are set",
			nil, nil, nil, nil, rules.OptionsPSSB009{},
			rule.PassedCheckResult("Pod does not have the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when security contexts are empty",
			&corev1.PodSecurityContext{}, &corev1.SecurityContext{}, &corev1.SecurityContext{}, &corev1.SecurityContext{}, rules.OptionsPSSB009{},
			rule.PassedCheckResult("Pod does not have the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when SELinuxOptions are nil inside the security context",
			&corev1.PodSecurityContext{SELinuxOptions: nil}, &corev1.SecurityContext{SELinuxOptions: nil}, nil, nil, rules.OptionsPSSB009{},
			rule.PassedCheckResult("Pod does not have the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when SELinux type is one of the allowed values",
			nil, &corev1.SecurityContext{SELinuxOptions: &corev1.SELinuxOptions{Type: "container_t"}}, nil, nil, rules.OptionsPSSB009{},
			rule.PassedCheckResult("Pod does not have the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when all allowed SELinux types are used",
			&corev1.PodSecurityContext{SELinuxOptions: &corev1.SELinuxOptions{Type: "container_init_t"}},
			&corev1.SecurityContext{SELinuxOptions: &corev1.SELinuxOptions{Type: "container_kvm_t"}},
			&corev1.SecurityContext{SELinuxOptions: &corev1.SELinuxOptions{Type: "container_engine_t"}},
			nil, rules.OptionsPSSB009{},
			rule.PassedCheckResult("Pod does not have the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when the pod-level SELinux user is set",
			seLinuxUserPodSC, nil, nil, nil, rules.OptionsPSSB009{},
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "seLinuxUser", "baduser")),
		),
		Entry("should fail when a container SELinux user is set",
			nil, seLinuxUserSC, nil, nil, rules.OptionsPSSB009{},
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "seLinuxUser", "baduser")),
		),
		Entry("should fail when a container SELinux role is set",
			nil, seLinuxRoleSC, nil, nil, rules.OptionsPSSB009{},
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "seLinuxRole", "badrole")),
		),
		Entry("should fail when a container SELinux type is disallowed",
			nil, seLinuxTypeSC, nil, nil, rules.OptionsPSSB009{},
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "seLinuxType", "badtype")),
		),
		Entry("should fail when an initContainer SELinux user is set",
			nil, nil, seLinuxUserSC, nil, rules.OptionsPSSB009{},
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "seLinuxUser", "baduser")),
		),
		Entry("should fail when an ephemeralContainer SELinux role is set",
			nil, nil, nil, seLinuxRoleSC, rules.OptionsPSSB009{},
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "ephemeralTest", "seLinuxRole", "badrole")),
		),
		Entry("should accept a violation with a custom justification when the pod is accept-listed",
			nil, seLinuxUserSC, nil, nil, acceptedOptions,
			rule.AcceptedCheckResult("SELinux options are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should accept a violation with the default justification when none is configured",
			nil, seLinuxUserSC, nil, nil, rules.OptionsPSSB009{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						},
					},
				},
			},
			rule.AcceptedCheckResult("Pod accepted to have the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass an accept-listed pod that has no violation",
			nil, nil, nil, nil, acceptedOptions,
			rule.PassedCheckResult("Pod does not have the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
	)

	It("should return one result per violated SELinux field when multiple fields are set on one container", func() {
		r := &rules.RulePSSB009{Client: fakeClient, Options: &rules.OptionsPSSB009{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{
			SELinuxOptions: &corev1.SELinuxOptions{User: "baduser", Role: "badrole", Type: "badtype"},
		}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "seLinuxUser", "baduser")),
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "seLinuxRole", "badrole")),
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "seLinuxType", "badtype")),
		}))
	})

	It("should return one result per violation when multiple containers violate", func() {
		r := &rules.RulePSSB009{Client: fakeClient, Options: &rules.OptionsPSSB009{}}
		pod := plainPod.DeepCopy()
		pod.Spec.SecurityContext = seLinuxUserPodSC
		pod.Spec.Containers[0].SecurityContext = seLinuxRoleSC
		pod.Spec.InitContainers[0].SecurityContext = seLinuxTypeSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "seLinuxUser", "baduser")),
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "seLinuxRole", "badrole")),
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "seLinuxType", "badtype")),
		}))
	})

	It("should collapse to a single pod-level Accepted result when an accepted pod has multiple violations", func() {
		r := &rules.RulePSSB009{Client: fakeClient, Options: &acceptedOptions}
		pod := plainPod.DeepCopy()
		pod.Spec.SecurityContext = seLinuxUserPodSC
		pod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{
			SELinuxOptions: &corev1.SELinuxOptions{User: "baduser", Role: "badrole"},
		}
		pod.Spec.InitContainers[0].SecurityContext = seLinuxTypeSC
		pod.Spec.EphemeralContainers[0].SecurityContext = seLinuxRoleSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("SELinux options are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RulePSSB009{Client: fakeClient, Options: &rules.OptionsPSSB009{}}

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
		pod1.Spec.Containers[0].SecurityContext = seLinuxUserSC
		pod1.OwnerReferences = []metav1.OwnerReference{
			{UID: "1", APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ReplicaSet"},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.Containers[0].SecurityContext = seLinuxUserSC
		pod2.OwnerReferences = []metav1.OwnerReference{
			{UID: "2", APIVersion: "apps/v1", Kind: "DaemonSet", Name: "bar"},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo", "container", "test", "seLinuxUser", "baduser")),
			rule.FailedCheckResult("Pod has the ability to set forbidden SELinux options.", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo", "container", "test", "seLinuxUser", "baduser")),
		}))
	})

	Describe("#Merge OptionsPSSB009", func() {
		It("should merge two OptionsPSSB009 by appending AcceptedPods", func() {
			base := &rules.OptionsPSSB009{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
			}
			override := &rules.OptionsPSSB009{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "override"}},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB009)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override"))
		})

		It("should handle merging two empty OptionsPSSB009", func() {
			merged, err := (&rules.OptionsPSSB009{}).Merge(&rules.OptionsPSSB009{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB009)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSB009{
			AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSB009{}, &option.ClusterObjectSelector{})
	})
})
