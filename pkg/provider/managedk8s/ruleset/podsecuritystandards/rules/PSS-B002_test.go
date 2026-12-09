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

	kubepod "github.com/gardener/diki/pkg/kubernetes/pod"
	"github.com/gardener/diki/pkg/provider/managedk8s/ruleset/podsecuritystandards/rules"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
	"github.com/gardener/diki/pkg/shared/kubernetes/option/mergetest"
)

var _ = Describe("#PSS-B002", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		acceptedOptions = rules.OptionsPSSB002{
			AcceptedPods: []option.AcceptedNamespacedObject{
				{
					NamespacedObjectSelector: option.NamespacedObjectSelector{
						LabelSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"foo": "bar"},
						},
						NamespaceLabelSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"foo": "bar"},
						},
					},
					Justification: "foo justify",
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
		r := &rules.RulePSSB002{Client: fakeClient, Options: &rules.OptionsPSSB002{}}
		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget()),
		}))
	})

	DescribeTable("Run cases",
		func(hostNetwork, hostPID, hostIPC bool, options rules.OptionsPSSB002, expectedResult rule.CheckResult) {
			r := &rules.RulePSSB002{Client: fakeClient, Options: &options}
			pod := plainPod.DeepCopy()
			pod.Spec.HostNetwork = hostNetwork
			pod.Spec.HostPID = hostPID
			pod.Spec.HostIPC = hostIPC

			Expect(fakeClient.Create(ctx, pod)).To(Succeed())
			Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

			ruleResult, err := r.Run(ctx)
			Expect(err).ToNot(HaveOccurred())
			Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{expectedResult}))
		},

		Entry("should pass when host namespaces are not set",
			false, false, false, rules.OptionsPSSB002{},
			rule.PassedCheckResult("Pod does not have the ability to share host namespaces", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when hostNetwork is set to true",
			true, false, false, rules.OptionsPSSB002{},
			rule.FailedCheckResult("Pod must not have the ability to share host namespaces", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when hostPID is set to true",
			false, true, false, rules.OptionsPSSB002{},
			rule.FailedCheckResult("Pod must not have the ability to share host namespaces", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when hostIPC is set to true",
			false, false, true, rules.OptionsPSSB002{},
			rule.FailedCheckResult("Pod must not have the ability to share host namespaces", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should accept when hostNetwork is set to true and pod matches accept list",
			true, false, false, acceptedOptions,
			rule.AcceptedCheckResult("foo justify", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should use default justification when accepted justification is empty",
			true, false, false,
			rules.OptionsPSSB002{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						},
					},
				},
			},
			rule.AcceptedCheckResult("Pod accepted to have the ability to share host namespaces", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		// Key invariant: a pod on the accept list that has no violation passes, not Accepted.
		Entry("should pass when pod matches accept list but host namespaces are not set",
			false, false, false, acceptedOptions,
			rule.PassedCheckResult("Pod does not have the ability to share host namespaces", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
	)

	It("should skip diki privileged pods", func() {
		r := &rules.RulePSSB002{Client: fakeClient, Options: &rules.OptionsPSSB002{}}
		pod := plainPod.DeepCopy()
		pod.Labels = map[string]string{
			kubepod.LabelComplianceRoleKey: kubepod.LabelComplianceRolePrivPod,
		}
		pod.Spec.HostNetwork = true
		pod.Spec.HostPID = true

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.SkippedCheckResult("Diki privileged pod requires host namespaces.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RulePSSB002{Client: fakeClient, Options: &rules.OptionsPSSB002{}}

		replicaSet := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "foo",
				Namespace: namespaceName,
				UID:       "1",
				OwnerReferences: []metav1.OwnerReference{
					{
						APIVersion: "apps/v1",
						Kind:       "Deployment",
						Name:       "foo",
					},
				},
			},
		}
		Expect(fakeClient.Create(ctx, replicaSet)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		// Pod owned by a ReplicaSet, which is owned by a Deployment.
		pod1 := plainPod.DeepCopy()
		pod1.Name = "foo-bar"
		pod1.Spec.HostNetwork = true
		pod1.OwnerReferences = []metav1.OwnerReference{
			{
				UID:        "1",
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "ReplicaSet",
			},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		// Pod owned directly by a DaemonSet.
		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.HostPID = true
		pod2.OwnerReferences = []metav1.OwnerReference{
			{
				UID:        "2",
				APIVersion: "apps/v1",
				Kind:       "DaemonSet",
				Name:       "bar",
			},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod must not have the ability to share host namespaces", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo")),
			rule.FailedCheckResult("Pod must not have the ability to share host namespaces", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo")),
		}))
	})

	Describe("#Merge OptionsPSSB002", func() {
		It("should merge two OptionsPSSB002 by appending AcceptedPods", func() {
			base := &rules.OptionsPSSB002{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"app": "base"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"ns": "base"}},
						},
						Justification: "base justification",
					},
				},
			}
			override := &rules.OptionsPSSB002{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"app": "override"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"ns": "override"}},
						},
						Justification: "override justification",
					},
				},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB002)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base justification"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override justification"))
		})

		It("should handle merging two empty OptionsPSSB002", func() {
			merged, err := (&rules.OptionsPSSB002{}).Merge(&rules.OptionsPSSB002{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB002)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSB002{
			AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSB002{}, &option.ClusterObjectSelector{})
	})
})
