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

	"github.com/gardener/diki/pkg/provider/managedk8s/ruleset/podsecuritystandards/rules"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
	"github.com/gardener/diki/pkg/shared/kubernetes/option/mergetest"
)

var _ = Describe("#PSS-B005", func() {
	var (
		fakeClient client.Client
		ctx        = context.TODO()
	)

	BeforeEach(func() {
		fakeClient = fakeclient.NewClientBuilder().Build()
	})

	It("should return the rule's identity on the result", func() {
		r := &rules.RulePSSB005{Client: fakeClient, Options: &rules.OptionsPSSB005{}}
		Expect(r.ID()).To(Equal("PSS-B005"))
		Expect(r.Name()).To(Equal("Host Path Volumes"))
		Expect(r.Severity()).To(Equal(rule.SeverityMedium))

		ruleResult, err := r.Run(ctx)
		Expect(err).ToNot(HaveOccurred())
		Expect(ruleResult.RuleID).To(Equal("PSS-B005"))
		Expect(ruleResult.RuleName).To(Equal("Host Path Volumes"))
		Expect(ruleResult.Severity).To(Equal(rule.SeverityMedium))
	})

	Describe("#Merge OptionsPSSB005", func() {
		mergetest.AssertNilOtherReturnsReceiver(&rules.OptionsPSSB005{
			AcceptedPods: []option.AcceptedPodVolumes{
				{
					AcceptedNamespacedObject: option.AcceptedNamespacedObject{Justification: "base"},
					VolumeNames:              []string{"vol1"},
				},
			},
		})
		mergetest.AssertWrongTypeErrors(&rules.OptionsPSSB005{}, &rules.OptionsPSSB006{})
	})
})
