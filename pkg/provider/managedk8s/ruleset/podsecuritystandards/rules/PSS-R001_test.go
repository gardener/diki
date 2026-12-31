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

var _ = Describe("#PSS-R001", func() {
	var (
		fakeClient    client.Client
		plainPod      *corev1.Pod
		ctx           = context.TODO()
		namespaceName = "foo"
		namespace     *corev1.Namespace

		hostPathVolume = corev1.Volume{Name: "volume-host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}
		nfsVolume      = corev1.Volume{Name: "volume-nfs", VolumeSource: corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs", Path: "/"}}}
		secretVolume   = corev1.Volume{Name: "volume-secret", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "foo"}}}

		acceptedPodVolumes = func(justification string, volumeNames ...string) rules.OptionsPSSR001 {
			return rules.OptionsPSSR001{
				AcceptedPods: []option.AcceptedPodVolumes{
					{
						AcceptedNamespacedObject: option.AcceptedNamespacedObject{
							NamespacedObjectSelector: option.NamespacedObjectSelector{
								LabelSelector:          &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
								NamespaceLabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"foo": "bar"}},
							},
							Justification: justification,
						},
						VolumeNames: volumeNames,
					},
				},
			}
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
		r := &rules.RulePSSR001{Client: fakeClient, Options: &rules.OptionsPSSR001{}}
		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{rule.PassedCheckResult("The cluster does not have any Pods.", rule.NewTarget())}))
	})

	DescribeTable("Run cases",
		func(volumes []corev1.Volume, options rules.OptionsPSSR001, expectedResults []rule.CheckResult) {
			r := &rules.RulePSSR001{Client: fakeClient, Options: &options}
			pod := plainPod.DeepCopy()
			pod.Spec.Volumes = volumes

			Expect(fakeClient.Create(ctx, pod)).To(Succeed())
			Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

			ruleResult, err := r.Run(ctx)
			Expect(err).ToNot(HaveOccurred())
			Expect(ruleResult.CheckResults).To(Equal(expectedResults))
		},

		Entry("should pass when the pod has no volumes",
			nil, rules.OptionsPSSR001{},
			[]rule.CheckResult{
				rule.PassedCheckResult("Pod does not have the ability to use disallowed volume types.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
			},
		),
		Entry("should pass when the pod only uses allowed volume types",
			[]corev1.Volume{
				{Name: "configmap", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "foo"}}}},
				{Name: "csi", VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "foo"}}},
				{Name: "downwardapi", VolumeSource: corev1.VolumeSource{DownwardAPI: &corev1.DownwardAPIVolumeSource{}}},
				{Name: "emptydir", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
				{Name: "ephemeral", VolumeSource: corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{}}},
				{Name: "image", VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: "foo"}}},
				{Name: "pvc", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "foo"}}},
				{Name: "projected", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{}}},
				secretVolume,
			}, rules.OptionsPSSR001{},
			[]rule.CheckResult{
				rule.PassedCheckResult("Pod does not have the ability to use disallowed volume types.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
			},
		),
		Entry("should fail when the pod uses a hostPath volume",
			[]corev1.Volume{hostPathVolume}, rules.OptionsPSSR001{},
			[]rule.CheckResult{
				rule.FailedCheckResult("Pod has the ability to use disallowed volume types.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume-host", "volumeType", "hostPath")),
			},
		),
		Entry("should fail with an unknown volume type when the volume sets no source",
			[]corev1.Volume{{Name: "volume-empty"}}, rules.OptionsPSSR001{},
			[]rule.CheckResult{
				rule.FailedCheckResult("Pod has the ability to use disallowed volume types.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume-empty", "volumeType", "unknown")),
			},
		),
		Entry("should fail only on the disallowed volumes when allowed and disallowed volumes are mixed",
			[]corev1.Volume{secretVolume, hostPathVolume, nfsVolume}, rules.OptionsPSSR001{},
			[]rule.CheckResult{
				rule.FailedCheckResult("Pod has the ability to use disallowed volume types.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume-host", "volumeType", "hostPath")),
				rule.FailedCheckResult("Pod has the ability to use disallowed volume types.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume-nfs", "volumeType", "nfs")),
			},
		),
		Entry("should accept a volume with a custom justification when its name is accept-listed",
			[]corev1.Volume{nfsVolume}, acceptedPodVolumes("nfs is accepted", "volume-nfs"),
			[]rule.CheckResult{
				rule.AcceptedCheckResult("nfs is accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume-nfs", "volumeType", "nfs")),
			},
		),
		Entry("should accept a volume with the default justification when none is configured",
			[]corev1.Volume{nfsVolume}, acceptedPodVolumes("", "*"),
			[]rule.CheckResult{
				rule.AcceptedCheckResult("Pod accepted to have the ability to use disallowed volume types.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume-nfs", "volumeType", "nfs")),
			},
		),
		Entry("should accept only the accept-listed volume and fail the other disallowed volume",
			[]corev1.Volume{hostPathVolume, nfsVolume}, acceptedPodVolumes("nfs is accepted", "*-nfs"),
			[]rule.CheckResult{
				rule.FailedCheckResult("Pod has the ability to use disallowed volume types.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume-host", "volumeType", "hostPath")),
				rule.AcceptedCheckResult("nfs is accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume-nfs", "volumeType", "nfs")),
			},
		),
		Entry("should accept every disallowed volume when the volume name selector matches all of them",
			[]corev1.Volume{hostPathVolume, secretVolume, nfsVolume}, acceptedPodVolumes("volumes are accepted", "volume-*"),
			[]rule.CheckResult{
				rule.AcceptedCheckResult("volumes are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume-host", "volumeType", "hostPath")),
				rule.AcceptedCheckResult("volumes are accepted", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume-nfs", "volumeType", "nfs")),
			},
		),
		Entry("should pass an accept-listed pod that has no violation",
			[]corev1.Volume{secretVolume}, acceptedPodVolumes("volumes are accepted", "*"),
			[]rule.CheckResult{
				rule.PassedCheckResult("Pod does not have the ability to use disallowed volume types.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
			},
		),
	)

	DescribeTable("Disallowed volume type names",
		func(source corev1.VolumeSource, expectedVolumeType string) {
			r := &rules.RulePSSR001{Client: fakeClient, Options: &rules.OptionsPSSR001{}}
			pod := plainPod.DeepCopy()
			pod.Spec.Volumes = []corev1.Volume{{Name: "volume", VolumeSource: source}}

			Expect(fakeClient.Create(ctx, pod)).To(Succeed())
			Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

			ruleResult, err := r.Run(ctx)
			Expect(err).ToNot(HaveOccurred())
			Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
				rule.FailedCheckResult("Pod has the ability to use disallowed volume types.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo", "volume", "volume", "volumeType", expectedVolumeType)),
			}))
		},

		Entry("hostPath", corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{}}, "hostPath"),
		Entry("gcePersistentDisk", corev1.VolumeSource{GCEPersistentDisk: &corev1.GCEPersistentDiskVolumeSource{}}, "gcePersistentDisk"),
		Entry("cephfs", corev1.VolumeSource{CephFS: &corev1.CephFSVolumeSource{}}, "cephfs"),
		Entry("storageos", corev1.VolumeSource{StorageOS: &corev1.StorageOSVolumeSource{}}, "storageos"),
	)

	It("should skip diki privileged pods", func() {
		r := &rules.RulePSSR001{Client: fakeClient, Options: &rules.OptionsPSSR001{}}
		pod := plainPod.DeepCopy()
		pod.Labels = map[string]string{"compliance.gardener.cloud/role": "diki-privileged-pod"}
		pod.Spec.Volumes = []corev1.Volume{hostPathVolume}

		Expect(fakeClient.Create(ctx, pod)).To(Succeed())
		Expect(fakeClient.Create(ctx, namespace)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.SkippedCheckResult("Diki privileged pod requires hostPath volumes.", rule.NewTarget("kind", "Pod", "name", "foo", "namespace", "foo")),
		}))
	})

	It("should return correct targets when pods have owner references", func() {
		r := &rules.RulePSSR001{Client: fakeClient, Options: &rules.OptionsPSSR001{}}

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
		pod1.Spec.Volumes = []corev1.Volume{nfsVolume}
		pod1.OwnerReferences = []metav1.OwnerReference{
			{UID: "1", APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ReplicaSet"},
		}
		Expect(fakeClient.Create(ctx, pod1)).To(Succeed())

		pod2 := plainPod.DeepCopy()
		pod2.Name = "foo-baz"
		pod2.Spec.Volumes = []corev1.Volume{nfsVolume}
		pod2.OwnerReferences = []metav1.OwnerReference{
			{UID: "2", APIVersion: "apps/v1", Kind: "DaemonSet", Name: "bar"},
		}
		Expect(fakeClient.Create(ctx, pod2)).To(Succeed())

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.CheckResults).To(Equal([]rule.CheckResult{
			rule.FailedCheckResult("Pod has the ability to use disallowed volume types.", rule.NewTarget("kind", "Deployment", "name", "foo", "namespace", "foo", "volume", "volume-nfs", "volumeType", "nfs")),
			rule.FailedCheckResult("Pod has the ability to use disallowed volume types.", rule.NewTarget("kind", "DaemonSet", "name", "bar", "namespace", "foo", "volume", "volume-nfs", "volumeType", "nfs")),
		}))
	})

	Describe("#Merge OptionsPSSR001", func() {
		It("should merge two OptionsPSSR001 by appending AcceptedPods", func() {
			base := &rules.OptionsPSSR001{
				AcceptedPods: []option.AcceptedPodVolumes{{AcceptedNamespacedObject: option.AcceptedNamespacedObject{Justification: "base"}}},
			}
			override := &rules.OptionsPSSR001{
				AcceptedPods: []option.AcceptedPodVolumes{{AcceptedNamespacedObject: option.AcceptedNamespacedObject{Justification: "override"}}},
			}

			merged, err := base.Merge(override)
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSR001)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(HaveLen(2))
			Expect(mergedOpts.AcceptedPods[0].Justification).To(Equal("base"))
			Expect(mergedOpts.AcceptedPods[1].Justification).To(Equal("override"))
		})

		It("should handle merging two empty OptionsPSSR001", func() {
			merged, err := (&rules.OptionsPSSR001{}).Merge(&rules.OptionsPSSR001{})
			Expect(err).ToNot(HaveOccurred())

			mergedOpts, ok := merged.(*rules.OptionsPSSR001)
			Expect(ok).To(BeTrue())
			Expect(mergedOpts.AcceptedPods).To(BeEmpty())
		})

		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSR001{
			AcceptedPods: []option.AcceptedPodVolumes{{AcceptedNamespacedObject: option.AcceptedNamespacedObject{Justification: "base"}}},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSR001{}, &option.ClusterObjectSelector{})
	})
})
