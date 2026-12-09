# SPDX-FileCopyrightText: Contributors to the Gardener project
#
# SPDX-License-Identifier: Apache-2.0

TAILWINDCSS                := $(TOOLS_BIN_DIR)/tailwindcss
ZIZMOR                     := $(TOOLS_BIN_DIR)/zizmor

# default tool versions
TAILWINDCSS_VERSION ?= v3.3.3
ZIZMOR_VERSION ?= v1.33.1

#########################################
# Tools                                 #
#########################################
$(TAILWINDCSS): $(call tool_version_file,$(TAILWINDCSS),$(TAILWINDCSS_VERSION))
	./hack/download-tailwindcss.sh $(TAILWINDCSS) $(TAILWINDCSS_VERSION)

$(ZIZMOR): $(call tool_version_file,$(ZIZMOR),$(ZIZMOR_VERSION))
	./hack/download-zizmor.sh $(ZIZMOR) $(ZIZMOR_VERSION)
