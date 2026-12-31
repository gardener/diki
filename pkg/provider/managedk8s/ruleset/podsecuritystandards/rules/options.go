// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package rules

type RuleOption interface {
	OptionsPSSB001 |
		OptionsPSSB002 |
		OptionsPSSB003 |
		OptionsPSSB004 |
		OptionsPSSB005 |
		OptionsPSSB006 |
		OptionsPSSR001
}
