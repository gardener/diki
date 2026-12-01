#!/bin/bash

# SPDX-FileCopyrightText: Contributors to the Gardener project
#
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

out_file="${1:?usage: download-tailwindcss.sh <out-file> <version>}"
version="${2:?usage: download-tailwindcss.sh <out-file> <version>}"

# sha256 of the linux-x64 asset from the release's sha256sums.txt; update when bumping TAILWINDCSS_VERSION (currently v3.3.3).
TAILWINDCSS_LINUX_X64_SHA256="157d0dd56995f698b17776680579d27414920c1aa3fff4bc7b99c4690b847717"

base_url="https://github.com/tailwindlabs/tailwindcss/releases/download/${version}"
platform=$(uname -s | tr '[:upper:]' '[:lower:]' | sed 's/darwin/macos/')-$(uname -m | sed 's/x86_64/x64/' | sed 's/aarch64/arm64/')

curl -Lf -o "${out_file}" "${base_url}/tailwindcss-${platform}"

# The hardcoded checksum is only maintained for the linux-x64 build used by CI.
# On other platforms (e.g. local macOS dev) the download is left unverified.
if [ "${platform}" = "linux-x64" ]; then
  echo "${TAILWINDCSS_LINUX_X64_SHA256}  ${out_file}" | sha256sum -c -
else
  echo "Warning: skipping tailwindcss checksum verification on unverified platform ${platform}"
fi

chmod +x "${out_file}"
