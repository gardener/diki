// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/gardener/diki/pkg/provider/managedk8s/ruleset/securityhardenedk8s/rules"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
	"github.com/gardener/diki/pkg/shared/kubernetes/option/mergetest"
)

var _ = Describe("#2008", func() {
	var (
		fakeClient client.Client
		ctx        = context.TODO()
	)

	BeforeEach(func() {
		fakeClient = fakeclient.NewClientBuilder().Build()
	})

	It("should return the rule's identity on the result", func() {
		r := &rules.Rule2008{Client: fakeClient, Options: &rules.Options2008{}}
		Expect(r.ID()).To(Equal("2008"))
		Expect(r.Name()).To(Equal("Pods must not mount host directories."))
		Expect(r.Severity()).To(Equal(rule.SeverityHigh))

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.RuleID).To(Equal("2008"))
		Expect(ruleResult.RuleName).To(Equal("Pods must not mount host directories."))
		Expect(ruleResult.Severity).To(Equal(rule.SeverityHigh))
	})

	Describe("#Merge Options2008", func() {
		mergetest.AssertNilOtherReturnsReceiver(&rules.Options2008{
			AcceptedPods: []option.AcceptedPodVolumes{
				{
					AcceptedNamespacedObject: option.AcceptedNamespacedObject{Justification: "base"},
					VolumeNames:              []string{"vol1"},
				},
			},
		})
		mergetest.AssertWrongTypeErrors(&rules.Options2008{}, &rules.Options2000{})
	})
})
