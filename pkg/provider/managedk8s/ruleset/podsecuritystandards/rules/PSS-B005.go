// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/rules"
)

var (
	_ rule.Rule     = &RulePSSB005{}
	_ rule.Severity = &RulePSSB005{}
)

type RulePSSB005 struct {
	Client  client.Client
	Options *OptionsPSSB005
}

type OptionsPSSB005 = rules.HostPathVolumesOptions

func (r *RulePSSB005) ID() string {
	return "PSS-B005"
}

func (r *RulePSSB005) Name() string {
	return "Host Path Volumes"
}

func (r *RulePSSB005) Severity() rule.SeverityLevel {
	return rule.SeverityMedium
}

func (r *RulePSSB005) Run(ctx context.Context) (rule.RuleResult, error) {
	shared := &rules.HostPathVolumesCheck{Client: r.Client, Options: r.Options}
	checkResults, err := shared.Run(ctx)
	return rule.Result(r, checkResults...), err
}
