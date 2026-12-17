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

var _ = Describe("#PSS-B004", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		allowedSC       = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_BIND_SERVICE"}}}
		disallowedSC    = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"SYS_ADMIN"}}}
		acceptedOptions = rules.OptionsPSSB004{
			AcceptedPods: []option.AcceptedNamespacedObject{
				{
					NamespacedObjectSelector: option.NamespacedObjectSelector{
						LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
					},
					Justification: "disallowed capabilities are accepted",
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
		r := &rules.RulePSSB004{Client: fakeClient, Options: &rules.OptionsPSSB004{}}
		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())}))
	})

	DescribeTable("Run cases",
		func(containerSC, initContainerSC, ephemeralContainerSC *corev1.SecurityContext, options rules.OptionsPSSB004, expectedResult rule.CheckResult) {
			r := &rules.RulePSSB004{Client: fakeClient, Options: &options}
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
			nil, nil, nil, rules.OptionsPSSB004{},
			rule.PassedCheckResult("Pod does not have containers that add disallowed capabilities.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when no capabilities are added",
			&corev1.SecurityContext{}, nil, nil, rules.OptionsPSSB004{},
			rule.PassedCheckResult("Pod does not have containers that add disallowed capabilities.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when only baseline-allowed capabilities are added",
			allowedSC, nil, nil, rules.OptionsPSSB004{},
			rule.PassedCheckResult("Pod does not have containers that add disallowed capabilities.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should warn when an allowed capability is added with the CAP_ prefix",
			&corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_NET_BIND_SERVICE"}}}, nil, nil, rules.OptionsPSSB004{},
			rule.WarningCheckResult("Pod has a container that adds an allowed capability using the non-canonical CAP_ prefix.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "CAP_NET_BIND_SERVICE")),
		),
		Entry("should fail when an allowed capability is added in lower case",
			&corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"net_bind_service"}}}, nil, nil, rules.OptionsPSSB004{},
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "net_bind_service")),
		),
		Entry("should fail when an allowed capability is added with a lower case cap_ prefix",
			&corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"cap_net_bind_service"}}}, nil, nil, rules.OptionsPSSB004{},
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "cap_net_bind_service")),
		),
		Entry("should return an accepted result when an accept-listed pod adds an allowed capability with the CAP_ prefix",
			&corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_CHOWN"}}}, nil, nil, acceptedOptions,
			rule.AcceptedCheckResult("disallowed capabilities are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when a container adds a disallowed capability",
			disallowedSC, nil, nil, rules.OptionsPSSB004{},
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "SYS_ADMIN")),
		),
		Entry("should fail when an initContainer adds a disallowed capability",
			nil, disallowedSC, nil, rules.OptionsPSSB004{},
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "capability", "SYS_ADMIN")),
		),
		Entry("should fail when an ephemeralContainer adds a disallowed capability",
			nil, nil, disallowedSC, rules.OptionsPSSB004{},
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "ephemeralTest", "capability", "SYS_ADMIN")),
		),
		Entry("should report the disallowed capability using its original spelling",
			&corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_SYS_ADMIN"}}}, nil, nil, rules.OptionsPSSB004{},
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "CAP_SYS_ADMIN")),
		),
		Entry("should accept a violation with a custom justification when the pod is accept-listed",
			disallowedSC, nil, nil, acceptedOptions,
			rule.AcceptedCheckResult("disallowed capabilities are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should accept a violation with the default justification when none is configured",
			disallowedSC, nil, nil, rules.OptionsPSSB004{
				AcceptedPods: []option.AcceptedNamespacedObject{
					{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						},
					},
				},
			},
			rule.AcceptedCheckResult("Pod accepted to have containers that add disallowed capabilities.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass an accept-listed pod that has no violation",
			nil, nil, nil, acceptedOptions,
			rule.PassedCheckResult("Pod does not have containers that add disallowed capabilities.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
	)

	It("should return one result per violation when multiple containers add disallowed capabilities", func() {
		r := &rules.RulePSSB004{Client: fakeClient, Options: &rules.OptionsPSSB004{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = disallowedSC
		pod.Spec.InitContainers[0].SecurityContext = disallowedSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "SYS_ADMIN")),
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "capability", "SYS_ADMIN")),
		}))
	})

	It("should return one result per disallowed capability when a container adds multiple disallowed capabilities", func() {
		r := &rules.RulePSSB004{Client: fakeClient, Options: &rules.OptionsPSSB004{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"SYS_ADMIN", "NET_ADMIN", "CAP_SYS_PTRACE"}}}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "SYS_ADMIN")),
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "NET_ADMIN")),
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "CAP_SYS_PTRACE")),
		}))
	})

	It("should only report the disallowed capabilities when a container adds both allowed and disallowed capabilities", func() {
		r := &rules.RulePSSB004{Client: fakeClient, Options: &rules.OptionsPSSB004{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_BIND_SERVICE", "SYS_ADMIN", "CHOWN", "NET_ADMIN"}}}
		pod.Spec.EphemeralContainers[0].SecurityContext = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"KILL", "SYS_MODULE"}}}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "SYS_ADMIN")),
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "NET_ADMIN")),
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "ephemeralTest", "capability", "SYS_MODULE")),
		}))
	})

	It("should report both warnings and failures when containers add disallowed and CAP_ prefixed allowed capabilities", func() {
		r := &rules.RulePSSB004{Client: fakeClient, Options: &rules.OptionsPSSB004{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_CHOWN", "SYS_ADMIN", "KILL"}}}
		pod.Spec.InitContainers[0].SecurityContext = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_SETUID"}}}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.WarningCheckResult("Pod has a container that adds an allowed capability using the non-canonical CAP_ prefix.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "CAP_CHOWN")),
			rule.WarningCheckResult("Pod has a container that adds an allowed capability using the non-canonical CAP_ prefix.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "initTest", "capability", "CAP_SETUID")),
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "container", "test", "capability", "SYS_ADMIN")),
		}))
	})

	It("should only return the accepted result and no warnings when an accept-listed pod has both", func() {
		r := &rules.RulePSSB004{Client: fakeClient, Options: &acceptedOptions}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_CHOWN", "SYS_ADMIN"}}}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("disallowed capabilities are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return a single accepted result when an accept-listed pod adds multiple disallowed capabilities", func() {
		r := &rules.RulePSSB004{Client: fakeClient, Options: &acceptedOptions}
		pod := plainPod.DeepCopy()
		pod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"SYS_ADMIN", "NET_ADMIN"}}}
		pod.Spec.InitContainers[0].SecurityContext = disallowedSC

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("disallowed capabilities are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RulePSSB004{Client: fakeClient, Options: &rules.OptionsPSSB004{}}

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
		pod1.Spec.Containers[0].SecurityContext = disallowedSC
		pod1.OwnerReferences = []metav1.OwnerReference{
			{UID: "1", APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ReplicaSet"},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.Containers[0].SecurityContext = disallowedSC
		pod2.OwnerReferences = []metav1.OwnerReference{
			{UID: "2", APIVersion: "apps/v1", Kind: "DaemonSet", Name: "bar"},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo", "container", "test", "capability", "SYS_ADMIN")),
			rule.FailedCheckResult("Pod has a container that adds a disallowed capability.", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo", "container", "test", "capability", "SYS_ADMIN")),
		}))
	})

	Describe("#Merge OptionsPSSB004", func() {
		It("should merge two OptionsPSSB004 by appending AcceptedPods", func() {
			base := &rules.OptionsPSSB004{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
			}
			override := &rules.OptionsPSSB004{
				AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "override"}},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB004)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override"))
		})

		It("should handle merging two empty OptionsPSSB004", func() {
			merged, err := (&rules.OptionsPSSB004{}).Merge(&rules.OptionsPSSB004{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSB004)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSB004{
			AcceptedPods: []option.AcceptedNamespacedObject{{Justification: "base"}},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSB004{}, &option.ClusterObjectSelector{})
	})
})
