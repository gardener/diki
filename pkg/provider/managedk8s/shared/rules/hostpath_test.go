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

	"github.com/gardener/diki/pkg/provider/managedk8s/shared/rules"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
	"github.com/gardener/diki/pkg/shared/kubernetes/option/mergetest"
)

var _ = Describe("#RuleHostPathVolumes", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		emptyDirVolume = corev1.Volume{Name: "empty", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}
		hostPathVolume = corev1.Volume{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/data"}}}

		acceptedOptions = rules.HostPathVolumesOptions{
			AcceptedPods: []option.AcceptedPodVolumes{
				{
					AcceptedNamespacedObject: option.AcceptedNamespacedObject{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
						},
						Justification: "hostPath volumes are accepted",
					},
					VolumeNames: []string{"*"},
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
		r := &rules.RuleHostPathVolumes{Client: fakeClient, Options: &rules.HostPathVolumesOptions{}}
		checkResults, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(checkResults).To(Equal([]rule.CheckResult{rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())}))
	})

	DescribeTable("Run cases",
		func(volumes []corev1.Volume, options rules.HostPathVolumesOptions, expectedResult rule.CheckResult) {
			r := &rules.RuleHostPathVolumes{Client: fakeClient, Options: &options}
			pod := plainPod.DeepCopy()
			pod.Spec.Volumes = volumes

			Expect(fakeClient.Create(ctx, pod)).To(Succeed())
			Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

			checkResults, err := r.Run(ctx)
			Expect(err).ToNot(HaveOccurred())
			Expect(checkResults).To(Equal([]rule.CheckResult{expectedResult}))
		},

		Entry("should pass when the pod has no volumes",
			nil, rules.HostPathVolumesOptions{},
			rule.PassedCheckResult("Pod does not use volumes of type hostPath.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should pass when the pod only uses non-hostPath volumes",
			[]corev1.Volume{emptyDirVolume}, rules.HostPathVolumesOptions{},
			rule.PassedCheckResult("Pod does not use volumes of type hostPath.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
		Entry("should fail when the pod uses a hostPath volume",
			[]corev1.Volume{hostPathVolume}, rules.HostPathVolumesOptions{},
			rule.FailedCheckResult("Pod must not use volumes of type hostPath.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "host")),
		),
		Entry("should accept a violation with a custom justification when the pod is accept-listed",
			[]corev1.Volume{hostPathVolume}, acceptedOptions,
			rule.AcceptedCheckResult("hostPath volumes are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "host")),
		),
		Entry("should accept a violation with the default justification when none is configured",
			[]corev1.Volume{hostPathVolume}, rules.HostPathVolumesOptions{
				AcceptedPods: []option.AcceptedPodVolumes{
					{
						AcceptedNamespacedObject: option.AcceptedNamespacedObject{
							NamespacedObjectSelector: option.NamespacedObjectSelector{
								LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
								NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							},
						},
						VolumeNames: []string{"*"},
					},
				},
			},
			rule.AcceptedCheckResult("Pod accepted to use volume of type hostPath.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "host")),
		),
		Entry("should pass an accept-listed pod that has no hostPath volume",
			[]corev1.Volume{emptyDirVolume}, acceptedOptions,
			rule.PassedCheckResult("Pod does not use volumes of type hostPath.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		),
	)

	It("should return one result per hostPath volume when multiple are present", func() {
		r := &rules.RuleHostPathVolumes{Client: fakeClient, Options: &rules.HostPathVolumesOptions{}}
		pod := plainPod.DeepCopy()
		pod.Spec.Volumes = []corev1.Volume{
			{Name: "host-one", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/one"}}},
			{Name: "host-two", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/two"}}},
		}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		checkResults, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(checkResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod must not use volumes of type hostPath.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "host-one")),
			rule.FailedCheckResult("Pod must not use volumes of type hostPath.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "host-two")),
		}))
	})

	It("should skip diki privileged pods", func() {
		r := &rules.RuleHostPathVolumes{Client: fakeClient, Options: &rules.HostPathVolumesOptions{}}
		pod := plainPod.DeepCopy()
		pod.Labels = map[string]string{"compliance.gardener.cloud/role": "diki-privileged-pod"}
		pod.Spec.Volumes = []corev1.Volume{hostPathVolume}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		checkResults, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(checkResults).To(Equal([]rule.CheckResult{
			rule.SkippedCheckResult("Diki privileged pod requires the use of hostPaths.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RuleHostPathVolumes{Client: fakeClient, Options: &rules.HostPathVolumesOptions{}}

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
		pod1.Spec.Volumes = []corev1.Volume{hostPathVolume}
		pod1.OwnerReferences = []metav1.OwnerReference{
			{UID: "1", APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ReplicaSet"},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.Volumes = []corev1.Volume{hostPathVolume}
		pod2.OwnerReferences = []metav1.OwnerReference{
			{UID: "2", APIVersion: "apps/v1", Kind: "DaemonSet", Name: "bar"},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		checkResults, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(checkResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod must not use volumes of type hostPath.", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo", "volume", "host")),
			rule.FailedCheckResult("Pod must not use volumes of type hostPath.", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo", "volume", "host")),
		}))
	})

	It("should accept all volumes that match the globbing pattern when a pod is matched", func() {
		r := &rules.RuleHostPathVolumes{Client: fakeClient, Options: &rules.HostPathVolumesOptions{
			AcceptedPods: []option.AcceptedPodVolumes{
				{
					AcceptedNamespacedObject: option.AcceptedNamespacedObject{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"pod": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"namespace": "foo"}},
						},
						Justification: "accepted wildcard",
					},
					VolumeNames: []string{"volume-*"},
				},
			},
		}}

		labeledNamespace := &corev1.Namespace{}
		labeledNamespace.Name = "labeledNamespace"
		labeledNamespace.Labels = map[string]string{"namespace": "foo"}
		Expect(fakeClient.Create(ctx, labeledNamespace)).To(Succeed())

		pod := plainPod.DeepCopy()
		pod.Name = "labeledNamespacePod"
		pod.Labels = map[string]string{"pod": "bar"}
		pod.Namespace = labeledNamespace.Name
		pod.Spec.Volumes = []corev1.Volume{
			{Name: "volume-1", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}},
			{Name: "volume-2", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}},
			{Name: "volume-3", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}},
			{Name: "volume4", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}},
			{Name: "permittedVolume", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{}}},
		}
		Expect(fakeClient.Create(ctx, pod)).To(Succeed())

		checkResults, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(checkResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("accepted wildcard", rule.NewTarget("kind", "Pod", "name", "labeledNamespacePod", "namespace", "labeledNamespace", "volume", "volume-1")),
			rule.AcceptedCheckResult("accepted wildcard", rule.NewTarget("kind", "Pod", "name", "labeledNamespacePod", "namespace", "labeledNamespace", "volume", "volume-2")),
			rule.AcceptedCheckResult("accepted wildcard", rule.NewTarget("kind", "Pod", "name", "labeledNamespacePod", "namespace", "labeledNamespace", "volume", "volume-3")),
			rule.FailedCheckResult("Pod must not use volumes of type hostPath.", rule.NewTarget("kind", "Pod", "name", "labeledNamespacePod", "namespace", "labeledNamespace", "volume", "volume4")),
		}))
	})

	It("should accept all volume names when a full wildcard is used", func() {
		r := &rules.RuleHostPathVolumes{Client: fakeClient, Options: &rules.HostPathVolumesOptions{
			AcceptedPods: []option.AcceptedPodVolumes{
				{
					AcceptedNamespacedObject: option.AcceptedNamespacedObject{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"pod": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"namespace": "foo"}},
						},
						Justification: "accepted full wildcard",
					},
					VolumeNames: []string{"*"},
				},
			},
		}}

		labeledNamespace := &corev1.Namespace{}
		labeledNamespace.Name = "labeledNamespace"
		labeledNamespace.Labels = map[string]string{"namespace": "foo"}
		Expect(fakeClient.Create(ctx, labeledNamespace)).To(Succeed())

		pod := plainPod.DeepCopy()
		pod.Name = "labeledNamespacePod"
		pod.Labels = map[string]string{"pod": "bar"}
		pod.Namespace = labeledNamespace.Name
		pod.Spec.Volumes = []corev1.Volume{
			{Name: "volume-1", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}},
			{Name: "second-volume", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}},
			{Name: "3-foo", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}},
			{Name: "bar-baz", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}},
		}
		Expect(fakeClient.Create(ctx, pod)).To(Succeed())

		checkResults, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(checkResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("accepted full wildcard", rule.NewTarget("kind", "Pod", "name", "labeledNamespacePod", "namespace", "labeledNamespace", "volume", "volume-1")),
			rule.AcceptedCheckResult("accepted full wildcard", rule.NewTarget("kind", "Pod", "name", "labeledNamespacePod", "namespace", "labeledNamespace", "volume", "second-volume")),
			rule.AcceptedCheckResult("accepted full wildcard", rule.NewTarget("kind", "Pod", "name", "labeledNamespacePod", "namespace", "labeledNamespace", "volume", "3-foo")),
			rule.AcceptedCheckResult("accepted full wildcard", rule.NewTarget("kind", "Pod", "name", "labeledNamespacePod", "namespace", "labeledNamespace", "volume", "bar-baz")),
		}))
	})

	It("should accept a volume if there are more than one options that target its pod", func() {
		r := &rules.RuleHostPathVolumes{Client: fakeClient, Options: &rules.HostPathVolumesOptions{
			AcceptedPods: []option.AcceptedPodVolumes{
				{
					AcceptedNamespacedObject: option.AcceptedNamespacedObject{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"pod": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"namespace": "foo"}},
						},
						Justification: "accepted prefix wildcard",
					},
					VolumeNames: []string{"*-volume"},
				},
				{
					AcceptedNamespacedObject: option.AcceptedNamespacedObject{
						NamespacedObjectSelector: option.NamespacedObjectSelector{
							LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"pod": "bar"}},
							NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"namespace": "foo"}},
						},
						Justification: "accepted suffix wildcard",
					},
					VolumeNames: []string{"volume-*"},
				},
			},
		}}

		labeledNamespace := &corev1.Namespace{}
		labeledNamespace.Name = "labeledNamespace"
		labeledNamespace.Labels = map[string]string{"namespace": "foo"}
		Expect(fakeClient.Create(ctx, labeledNamespace)).To(Succeed())

		pod := plainPod.DeepCopy()
		pod.Name = "labeledNamespacePod"
		pod.Labels = map[string]string{"pod": "bar"}
		pod.Namespace = labeledNamespace.Name
		pod.Spec.Volumes = []corev1.Volume{
			{Name: "volume-suffix", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}},
			{Name: "prefix-volume", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}},
		}
		Expect(fakeClient.Create(ctx, pod)).To(Succeed())

		checkResults, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(checkResults).To(Equal([]rule.CheckResult{
			rule.AcceptedCheckResult("accepted suffix wildcard", rule.NewTarget("kind", "Pod", "name", "labeledNamespacePod", "namespace", "labeledNamespace", "volume", "volume-suffix")),
			rule.AcceptedCheckResult("accepted prefix wildcard", rule.NewTarget("kind", "Pod", "name", "labeledNamespacePod", "namespace", "labeledNamespace", "volume", "prefix-volume")),
		}))
	})

	Describe("#Merge HostPathVolumesOptions", func() {
		It("should merge two HostPathVolumesOptions by appending AcceptedPods", func() {
			base := &rules.HostPathVolumesOptions{
				AcceptedPods: []option.AcceptedPodVolumes{{AcceptedNamespacedObject: option.AcceptedNamespacedObject{Justification: "base"}}},
			}
			override := &rules.HostPathVolumesOptions{
				AcceptedPods: []option.AcceptedPodVolumes{{AcceptedNamespacedObject: option.AcceptedNamespacedObject{Justification: "override"}}},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.HostPathVolumesOptions)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override"))
		})

		It("should handle merging two empty HostPathVolumesOptions", func() {
			merged, err := (&rules.HostPathVolumesOptions{}).Merge(&rules.HostPathVolumesOptions{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.HostPathVolumesOptions)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.HostPathVolumesOptions{
			AcceptedPods: []option.AcceptedPodVolumes{{AcceptedNamespacedObject: option.AcceptedNamespacedObject{Justification: "base"}}},
		})
		mergetest.AssertWrongTypeErrors(&rules.HostPathVolumesOptions{}, &option.ClusterObjectSelector{})
	})
})
