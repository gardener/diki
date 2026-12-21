// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	sharedrules "github.com/gardener/diki/pkg/provider/managedk8s/shared/rules"
	"github.com/gardener/diki/pkg/rule"
	"github.com/gardener/diki/pkg/shared/kubernetes/option"
)

var (
	_ rule.Rule              = &Rule2008{}
	_ rule.Severity          = &Rule2008{}
	_ option.Option          = &Options2008{}
	_ option.MergeableOption = &Options2008{}
)

type Rule2008 struct {
	Client  client.Client
	Options *Options2008
}

type Options2008 = sharedrules.HostPathVolumesOptions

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
	shared := &sharedrules.RuleHostPathVolumes{Client: r.Client, Options: r.Options}
	checkResults, err := shared.Run(ctx)
	if err != nil {
		return rule.RuleResult{}, err
	}
	return rule.Result(r, checkResults...), nil
}
