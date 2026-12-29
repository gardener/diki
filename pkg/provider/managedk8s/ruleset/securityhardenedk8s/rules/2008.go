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
	_ rule.Rule     = &Rule2008{}
	_ rule.Severity = &Rule2008{}
)

type Rule2008 struct {
	Client  client.Client
	Options *Options2008
}

type Options2008 = rules.HostPathVolumesOptions

func (r *Rule2008) ID() string {
	return "2008"
}

func (r *Rule2008) Name() string {
	return "Pods must not mount host directories."
}

func (r *Rule2008) Severity() rule.SeverityLevel {
	return rule.SeverityHigh
}

func (r *Rule2008) Run(ctx context.Context) (rule.RuleResult, error) {
	shared := &rules.HostPathVolumesCheck{Client: r.Client, Options: r.Options}
	checkResults, err := shared.Run(ctx)
	return rule.Result(r, checkResults...), err
}
