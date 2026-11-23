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

var _ = Describe("#PSS-B006", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		hostPorts       = []corev1.ContainerPort{{ContainerPort: 80, HostPort: 8080}}
		acceptedOptions = rules.OptionsPSSB006{
			AcceptedPods: []option.AcceptedNamespacedObject{
				{
					NamespacedObjectSelector: option.NamespacedObjectSelector{
						LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
					},
					Justification: "host ports are accepted",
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
		r := &rules.RulePSSB006{Client: fakeClient, Options: &rules.OptionsPSSB006{}}
		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())}))
	})

	DescribeTable("Run cases",
		func(containerPorts, initContainerPorts, ephemeralContainerPorts []corev1.ContainerPort, options rules.OptionsPSSB006, expectedResult rule.CheckResult) {
			r := &rules.RulePSSB006{Client: fakeClient, Options: &options}
			pod := plainPod.DeepCopy()
			pod.Spec.Containers[0].Ports = containerPorts
			pod.Spec.InitContainers[0].Ports = initContainerPorts
			pod.Spec.EphemeralContainers[0].Ports = ephemeralContainerPorts

			Expect(fakeClient.Create(ctx, pod)).To(Succeed())
			Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

			ruleResult, err := r.Run(ctx)
			Expect(err).ToNot(HaveOccurred())
			Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{expectedResult}))
		},

		Entry("should pass when no ports are set",
			nil, nil, nil, rules.OptionsPSSB006{},
			rule.PassedCheckResult("Pod does not have the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when ports do not set hostPort",
			[]corev1.ContainerPort{{ContainerPort: 80}}, nil, nil, rules.OptionsPSSB006{},
			rule.PassedCheckResult("Pod does not have the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when hostPort is set to 0",
			[]corev1.ContainerPort{{ContainerPort: 80, HostPort: 0}}, nil, nil, rules.OptionsPSSB006{},
			rule.PassedCheckResult("Pod does not have the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when a container uses a hostPort",
			hostPorts, nil, nil, rules.OptionsPSSB006{},
			rule.FailedCheckResult("Pod has the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "hostPort", "8080")),
		),
		Entry("should fail when an initContainer uses a hostPort",
			nil, hostPorts, nil, rules.OptionsPSSB006{},
			rule.FailedCheckResult("Pod has the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "hostPort", "8080")),
		),
		Entry("should fail when an ephemeralContainer uses a hostPort",
			nil, nil, hostPorts, rules.OptionsPSSB006{},
			rule.FailedCheckResult("Pod has the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "ephemeralTest", "hostPort", "8080")),
		),
		Entry("should accept a violation with a custom justification when the pod is accept-listed",
			hostPorts, nil, nil, acceptedOptions,
			rule.AcceptedCheckResult("host ports are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should accept a violation with the default justification when none is configured",
			hostPorts, nil, nil, rules.OptionsPSSB006{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						},
					},
				},
			},
			rule.AcceptedCheckResult("Pod accepted to have the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass an accept-listed pod that has no violation",
			nil, nil, nil, acceptedOptions,
			rule.PassedCheckResult("Pod does not have the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
	)

	It("should return one result per hostPort when a container uses multiple hostPorts", func() {
		r := &rules.RulePSSB006{Client: fakeClient, Options: &rules.OptionsPSSB006{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].Ports = []corev1.ContainerPort{
			{ContainerPort: 80, HostPort: 8080},
			{ContainerPort: 81},
			{ContainerPort: 443, HostPort: 8443},
		}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "hostPort", "8080")),
			rule.FailedCheckResult("Pod has the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "hostPort", "8443")),
		}))
	})

	It("should return one result per violation when multiple containers use hostPorts", func() {
		r := &rules.RulePSSB006{Client: fakeClient, Options: &rules.OptionsPSSB006{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].Ports = hostPorts
		pod.Spec.InitContainers[0].Ports = hostPorts
		pod.Spec.EphemeralContainers[0].Ports = hostPorts

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "hostPort", "8080")),
			rule.FailedCheckResult("Pod has the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "hostPort", "8080")),
			rule.FailedCheckResult("Pod has the ability to use host ports.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "ephemeralTest", "hostPort", "8080")),
		}))
	})

	It("should collapse to a single pod-level Accepted result when an accepted pod has multiple violations", func() {
		r := &rules.RulePSSB006{Client: fakeClient, Options: &acceptedOptions}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].Ports = []corev1.ContainerPort{
			{ContainerPort: 80, HostPort: 8080},
			{ContainerPort: 443, HostPort: 8443},
		}
		pod.Spec.InitContainers[0].Ports = hostPorts
		pod.Spec.EphemeralContainers[0].Ports = hostPorts

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("host ports are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RulePSSB006{Client: fakeClient, Options: &rules.OptionsPSSB006{}}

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
		pod1.Spec.Containers[0].Ports = hostPorts
		pod1.OwnerReferences = []metav1.OwnerReference{
			{UID: "1", APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ReplicaSet"},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.Containers[0].Ports = hostPorts
		pod2.OwnerReferences = []metav1.OwnerReference{
			{UID: "2", APIVersion: "apps/v1", Kind: "DaemonSet", Name: "bar"},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use host ports.", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo", "container", "test", "hostPort", "8080")),
			rule.FailedCheckResult("Pod has the ability to use host ports.", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo", "container", "test", "hostPort", "8080")),
		}))
	})

	Describe("#Merge OptionsPSSB006", func() {
		It("should merge two OptionsPSSB006 by appending AcceptedPods", func() {
			base := &rules.OptionsPSSB006{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
			}
			override := &rules.OptionsPSSB006{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "override"}},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB006)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override"))
		})

		It("should handle merging two empty OptionsPSSB006", func() {
			merged, err := (&rules.OptionsPSSB006{}).Merge(&rules.OptionsPSSB006{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB006)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSB006{
			AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSB006{}, &rules.OptionsPSSB004{})
	})
})
