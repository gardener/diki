#!/bin/sh

# SPDX-FileCopyrightText: Contributors to the Gardener project
#
# SPDX-License-Identifier: Apache-2.0

# Installs the nerdctl binary for the given version and architecture into
# /usr/local/bin. The sha256 checksum is resolved at build time from the GitHub
# release API (the asset's `digest` field) and the download is verified against
# it. Intended to run inside the diki-ops build stage (requires curl and jq).
#
# Usage: install-nerdctl.sh <version> <arch>

set -eu

trap 'rm -f /nerdctl.tar.gz "$0"' EXIT HUP INT QUIT PIPE TERM

version="${1:?usage: install-nerdctl.sh <version> <arch>}"
arch="${2:?usage: install-nerdctl.sh <version> <arch>}"

asset="nerdctl-${version}-linux-${arch}.tar.gz"

echo "resolving checksum for ${asset} from the GitHub release API"
digest="$(curl -sLf \
    -H 'Accept: application/vnd.github+json' \
    -H 'X-GitHub-Api-Version: 2022-11-28' \
    "https://api.github.com/repos/containerd/nerdctl/releases/tags/v${version}" \
  | jq -r --arg a "${asset}" '.assets[] | select(.name == $a) | .digest // ""' \
  | sed 's/^sha256://')"

if [ -z "${digest}" ]; then
  echo "FAIL: GitHub API reported no digest for ${asset}" >&2
  exit 1
fi
echo "resolved digest: ${digest}"

curl -sLf "https://github.com/containerd/nerdctl/releases/download/v${version}/${asset}" -o /nerdctl.tar.gz
echo "${digest}  /nerdctl.tar.gz" | sha256sum -c -

tar -C /usr/local/bin -xzf /nerdctl.tar.gz nerdctl
