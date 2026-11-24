// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package podsecuritystandards

import (
	"github.com/gardener/diki/pkg/config/merge"
	"github.com/gardener/diki/pkg/provider/managedk8s/ruleset/podsecuritystandards/rules"
)

// RegisterMergeFuncs registers all rule option merge functions for the
// Pod Security Standards ruleset (managedk8s provider).
func RegisterMergeFuncs(r *merge.Registry) {
	for _, version := range SupportedVersions {
		registerV01MergeFuncs(r, version)
	}
}

func registerV01MergeFuncs(r *merge.Registry, version string) {
	key := func(ruleID string) merge.RegistryKey {
		return merge.RegistryKey{
			ProviderID: "managedk8s",
			RulesetID:  RulesetID,
			Version:    version,
			RuleID:     ruleID,
		}
	}

	merge.RegisterMergeFunc[rules.OptionsPSSB001](r, key("PSS-B001"))
	merge.RegisterMergeFunc[rules.OptionsPSSB002](r, key("PSS-B002"))
	merge.RegisterMergeFunc[rules.OptionsPSSB003](r, key("PSS-B003"))
	merge.RegisterMergeFunc[rules.OptionsPSSB004](r, key("PSS-B004"))
	merge.RegisterMergeFunc[rules.OptionsPSSB005](r, key("PSS-B005"))
	merge.RegisterMergeFunc[rules.OptionsPSSB006](r, key("PSS-B006"))
	merge.RegisterMergeFunc[rules.OptionsPSSB007](r, key("PSS-B007"))
}
