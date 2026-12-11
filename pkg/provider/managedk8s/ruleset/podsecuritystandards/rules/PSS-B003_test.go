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

var _ = Describe("#PSS-B003", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		privilegedSC    = &corev1.SecurityContext{Privileged: new(true)}
		acceptedOptions = rules.OptionsPSSB003{
			AcceptedPods: []option.AcceptedNamespacedObject{
				{
					NamespacedObjectSelector: option.NamespacedObjectSelector{
						LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
					},
					Justification: "privileged containers are accepted",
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
		r := &rules.RulePSSB003{Client: fakeClient, Options: &rules.OptionsPSSB003{}}
		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())}))
	})

	DescribeTable("Run cases",
		func(containerSC, initContainerSC, ephemeralContainerSC *corev1.SecurityContext, options rules.OptionsPSSB003, expectedResult rule.CheckResult) {
			r := &rules.RulePSSB003{Client: fakeClient, Options: &options}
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

		Entry("should pass when no securityContext is set",
			nil, nil, nil, rules.OptionsPSSB003{},
			rule.PassedCheckResult("Pod does not have the ability to run privileged containers.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when securityContext does not set privileged",
			&corev1.SecurityContext{}, nil, nil, rules.OptionsPSSB003{},
			rule.PassedCheckResult("Pod does not have the ability to run privileged containers.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when privileged is set to false",
			&corev1.SecurityContext{Privileged: new(false)}, nil, nil, rules.OptionsPSSB003{},
			rule.PassedCheckResult("Pod does not have the ability to run privileged containers.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when a container runs privileged",
			privilegedSC, nil, nil, rules.OptionsPSSB003{},
			rule.FailedCheckResult("Pod has the ability to run privileged containers.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test")),
		),
		Entry("should fail when an initContainer runs privileged",
			nil, privilegedSC, nil, rules.OptionsPSSB003{},
			rule.FailedCheckResult("Pod has the ability to run privileged containers.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest")),
		),
		Entry("should fail when an ephemeralContainer runs privileged",
			nil, nil, privilegedSC, rules.OptionsPSSB003{},
			rule.FailedCheckResult("Pod has the ability to run privileged containers.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "ephemeralTest")),
		),
		Entry("should accept a violation with a custom justification when the pod is accept-listed",
			privilegedSC, nil, nil, acceptedOptions,
			rule.AcceptedCheckResult("privileged containers are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should accept a violation with the default justification when none is configured",
			privilegedSC, nil, nil, rules.OptionsPSSB003{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						},
					},
				},
			},
			rule.AcceptedCheckResult("Pod accepted to have the ability to run privileged containers.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass an accept-listed pod that has no violation",
			nil, nil, nil, acceptedOptions,
			rule.PassedCheckResult("Pod does not have the ability to run privileged containers.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
	)

	It("should return one result per violation when multiple containers run privileged", func() {
		r := &rules.RulePSSB003{Client: fakeClient, Options: &rules.OptionsPSSB003{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = privilegedSC
		pod.Spec.InitContainers[0].SecurityContext = privilegedSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to run privileged containers.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test")),
			rule.FailedCheckResult("Pod has the ability to run privileged containers.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest")),
		}))
	})

	It("should collapse to a single pod-level Accepted result when an accepted pod has multiple violations", func() {
		r := &rules.RulePSSB003{Client: fakeClient, Options: &acceptedOptions}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = privilegedSC
		pod.Spec.InitContainers[0].SecurityContext = privilegedSC
		pod.Spec.EphemeralContainers[0].SecurityContext = privilegedSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("privileged containers are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should skip diki privileged pods", func() {
		r := &rules.RulePSSB003{Client: fakeClient, Options: &rules.OptionsPSSB003{}}
		pod := plainPod.DeepCopy()
		pod.Labels = map[string]string{"compliance.gardener.cloud/role": "diki-privileged-pod"}
		pod.Spec.Containers[0].SecurityContext = privilegedSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.SkippedCheckResult("Diki privileged pod requires privileged mode.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RulePSSB003{Client: fakeClient, Options: &rules.OptionsPSSB003{}}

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
		pod1.Spec.Containers[0].SecurityContext = privilegedSC
		pod1.OwnerReferences = []metav1.OwnerReference{
			{UID: "1", APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ReplicaSet"},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.Containers[0].SecurityContext = privilegedSC
		pod2.OwnerReferences = []metav1.OwnerReference{
			{UID: "2", APIVersion: "apps/v1", Kind: "DaemonSet", Name: "bar"},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to run privileged containers.", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo", "container", "test")),
			rule.FailedCheckResult("Pod has the ability to run privileged containers.", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo", "container", "test")),
		}))
	})

	Describe("#Merge OptionsPSSB003", func() {
		It("should merge two OptionsPSSB003 by appending AcceptedPods", func() {
			base := &rules.OptionsPSSB003{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
			}
			override := &rules.OptionsPSSB003{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "override"}},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB003)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override"))
		})

		It("should handle merging two empty OptionsPSSB003", func() {
			merged, err := (&rules.OptionsPSSB003{}).Merge(&rules.OptionsPSSB003{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB003)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSB003{
			AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSB003{}, &rules.OptionsPSSB002{})
	})
})
