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

var _ = Describe("#PSS-B012", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		unsafeSysctls   = []corev1.Sysctl{{Name: "kernel.msgmax", Value: "65536"}}
		acceptedOptions = rules.OptionsPSSB012{
			AcceptedPods: []option.AcceptedNamespacedObject{
				{
					NamespacedObjectSelector: option.NamespacedObjectSelector{
						LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
					},
					Justification: "unsafe sysctls are accepted",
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
				Containers: []corev1.Container{{Name: "test"}},
			},
		}
	})

	It("should pass when no pods are present for evaluation", func() {
		r := &rules.RulePSSB012{Client: fakeClient, Options: &rules.OptionsPSSB012{}}
		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())}))
	})

	DescribeTable("Run cases",
		func(podSC *corev1.PodSecurityContext, options rules.OptionsPSSB012, expectedResult rule.CheckResult) {
			r := &rules.RulePSSB012{Client: fakeClient, Options: &options}
			pod := plainPod.DeepCopy()
			pod.Spec.SecurityContext = podSC

			Expect(fakeClient.Create(ctx, pod)).To(Succeed())
			Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

			ruleResult, err := r.Run(ctx)
			Expect(err).ToNot(HaveOccurred())
			Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{expectedResult}))
		},

		Entry("should pass when no pod security context is set",
			nil, rules.OptionsPSSB012{},
			rule.PassedCheckResult("Pod does not have the ability to use unsafe sysctls.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when the pod security context has no sysctls",
			&corev1.PodSecurityContext{}, rules.OptionsPSSB012{},
			rule.PassedCheckResult("Pod does not have the ability to use unsafe sysctls.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when only safe sysctls are set",
			&corev1.PodSecurityContext{Sysctls: []corev1.Sysctl{
				{Name: "kernel.shm_rmid_forced", Value: "0"},
				{Name: "net.ipv4.ip_local_port_range", Value: "1024 65535"},
				{Name: "net.ipv4.tcp_syncookies", Value: "1"},
			}}, rules.OptionsPSSB012{},
			rule.PassedCheckResult("Pod does not have the ability to use unsafe sysctls.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when an unsafe sysctl is set",
			&corev1.PodSecurityContext{Sysctls: unsafeSysctls}, rules.OptionsPSSB012{},
			rule.FailedCheckResult("Pod has the ability to use unsafe sysctls.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "sysctl", "kernel.msgmax")),
		),
		Entry("should fail only on the unsafe sysctl when safe and unsafe sysctls are mixed",
			&corev1.PodSecurityContext{Sysctls: []corev1.Sysctl{
				{Name: "net.ipv4.tcp_syncookies", Value: "1"},
				{Name: "kernel.msgmax", Value: "65536"},
			}}, rules.OptionsPSSB012{},
			rule.FailedCheckResult("Pod has the ability to use unsafe sysctls.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "sysctl", "kernel.msgmax")),
		),
		Entry("should accept a violation with a custom justification when the pod is accept-listed",
			&corev1.PodSecurityContext{Sysctls: unsafeSysctls}, acceptedOptions,
			rule.AcceptedCheckResult("unsafe sysctls are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should accept a violation with the default justification when none is configured",
			&corev1.PodSecurityContext{Sysctls: unsafeSysctls}, rules.OptionsPSSB012{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						},
					},
				},
			},
			rule.AcceptedCheckResult("Pod accepted to have the ability to use unsafe sysctls.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass an accept-listed pod that has no violation",
			nil, acceptedOptions,
			rule.PassedCheckResult("Pod does not have the ability to use unsafe sysctls.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
	)

	It("should return one result per unsafe sysctl when multiple unsafe sysctls are set", func() {
		r := &rules.RulePSSB012{Client: fakeClient, Options: &rules.OptionsPSSB012{}}
		pod := plainPod.DeepCopy()
		pod.Spec.SecurityContext = &corev1.PodSecurityContext{Sysctls: []corev1.Sysctl{
			{Name: "kernel.msgmax", Value: "65536"},
			{Name: "net.ipv4.tcp_syncookies", Value: "1"},
			{Name: "net.core.somaxconn", Value: "1024"},
		}}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use unsafe sysctls.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "sysctl", "kernel.msgmax")),
			rule.FailedCheckResult("Pod has the ability to use unsafe sysctls.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "sysctl", "net.core.somaxconn")),
		}))
	})

	It("should collapse to a single pod-level Accepted result when an accepted pod has multiple violations", func() {
		r := &rules.RulePSSB012{Client: fakeClient, Options: &acceptedOptions}
		pod := plainPod.DeepCopy()
		pod.Spec.SecurityContext = &corev1.PodSecurityContext{Sysctls: []corev1.Sysctl{
			{Name: "kernel.msgmax", Value: "65536"},
			{Name: "net.core.somaxconn", Value: "1024"},
		}}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("unsafe sysctls are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RulePSSB012{Client: fakeClient, Options: &rules.OptionsPSSB012{}}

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
		pod1.Spec.SecurityContext = &corev1.PodSecurityContext{Sysctls: unsafeSysctls}
		pod1.OwnerReferences = []metav1.OwnerReference{
			{UID: "1", APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ReplicaSet"},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.SecurityContext = &corev1.PodSecurityContext{Sysctls: unsafeSysctls}
		pod2.OwnerReferences = []metav1.OwnerReference{
			{UID: "2", APIVersion: "apps/v1", Kind: "DaemonSet", Name: "bar"},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use unsafe sysctls.", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo", "sysctl", "kernel.msgmax")),
			rule.FailedCheckResult("Pod has the ability to use unsafe sysctls.", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo", "sysctl", "kernel.msgmax")),
		}))
	})

	Describe("#Merge OptionsPSSB012", func() {
		It("should merge two OptionsPSSB012 by appending AcceptedPods", func() {
			base := &rules.OptionsPSSB012{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
			}
			override := &rules.OptionsPSSB012{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "override"}},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB012)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override"))
		})

		It("should handle merging two empty OptionsPSSB012", func() {
			merged, err := (&rules.OptionsPSSB012{}).Merge(&rules.OptionsPSSB012{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB012)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSB012{
			AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSB012{}, &option.ClusterObjectSelector{})
	})
})
