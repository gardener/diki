#!/bin/bash

# SPDX-FileCopyrightText: Contributors to the Gardener project
#
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

out_file="${1:?usage: download-tailwindcss.sh <out-file> <version>}"
version="${2:?usage: download-tailwindcss.sh <out-file> <version>}"

# sha256 of each asset from the release's sha256sums.txt; update when bumping TAILWINDCSS_VERSION (currently v3.3.3).
base_url="https://github.com/tailwindlabs/tailwindcss/releases/download/${version}"
platform=$(uname -s | tr '[:upper:]' '[:lower:]' | sed 's/darwin/macos/')-$(uname -m | sed 's/x86_64/x64/' | sed 's/aarch64/arm64/' | sed 's/armv7l/armv7/')

# Remove a partially downloaded or unverified binary if any step below fails.
trap 'rm -f "${out_file}"' EXIT HUP INT QUIT PIPE TERM

curl -Lf -o "${out_file}" "${base_url}/tailwindcss-${platform}"

case "${platform}" in
  linux-x64)    expected_sha256="157d0dd56995f698b17776680579d27414920c1aa3fff4bc7b99c4690b847717" ;;
  linux-arm64)  expected_sha256="6d87bf409ed4b8cab9b43861a1fffcde07d43740db7a742eff06ebbcbca529e3" ;;
  linux-armv7)  expected_sha256="77490ad1c9644945b80114cd5155a998989d5f0c4bb9c8c2e15c2ef76e180751" ;;
  macos-x64)    expected_sha256="e1cbeb1e49644347e8edf562d5a44a38c857e24cbb7443701a1da3a939de40ba" ;;
  macos-arm64)  expected_sha256="b65b00ced53a464ef1ab54f734d0e50741adde2469bc093bd953be806b98129b" ;;
  *)            expected_sha256="" ;;
esac

if [ -n "${expected_sha256}" ]; then
  echo "${expected_sha256}  ${out_file}" | shasum -a 256 -c -
else
  echo "Warning: skipping tailwindcss checksum verification on unverified platform ${platform}"
fi

chmod +x "${out_file}"

# Download succeeded and verified; keep the binary.
trap - EXIT HUP INT QUIT PIPE TERM
