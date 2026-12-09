#!/bin/bash

# SPDX-FileCopyrightText: Contributors to the Gardener project
#
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

out_file="${1:?usage: download-zizmor.sh <out-file> <version>}"
version="${2:?usage: download-zizmor.sh <out-file> <version>}"

# Map the host to zizmor's release target triple.
os=$(uname -s)
arch=$(uname -m)
case "${os}/${arch}" in
  Linux/x86_64)          target="x86_64-unknown-linux-gnu" ;;
  Linux/aarch64|Linux/arm64) target="aarch64-unknown-linux-gnu" ;;
  Darwin/x86_64)         target="x86_64-apple-darwin" ;;
  Darwin/arm64)          target="aarch64-apple-darwin" ;;
  *) echo "Unsupported platform ${os}/${arch} for zizmor" >&2; exit 1 ;;
esac

asset="zizmor-${target}.tar.gz"
base_url="https://github.com/zizmorcore/zizmor/releases/download/${version}"

# sha256 of each release tarball; zizmor publishes no checksum files, so these are
# computed from the downloaded assets. Update when bumping ZIZMOR_VERSION (currently v1.33.1).
case "${target}" in
  x86_64-unknown-linux-gnu)  expected_sha256="3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43" ;;
  aarch64-unknown-linux-gnu) expected_sha256="aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35" ;;
  x86_64-apple-darwin)       expected_sha256="8b609d38243c6dd6ddd29bf93d02d886eb507383fe4735b1cde73e66e4de4f29" ;;
  aarch64-apple-darwin)      expected_sha256="68516d45723aac36e9c87c47d56e8418009fcb919c6ceb44514d85b9d0c1c011" ;;
  *)                         expected_sha256="" ;;
esac

tmp_dir="$(mktemp -d)"
tarball="${tmp_dir}/${asset}"

# Remove partially downloaded/unverified artifacts if any step below fails.
trap 'rm -rf "${tmp_dir}"; rm -f "${out_file}"' EXIT HUP INT QUIT PIPE TERM

curl -Lf -o "${tarball}" "${base_url}/${asset}"

if [ -n "${expected_sha256}" ]; then
  echo "${expected_sha256}  ${tarball}" | shasum -a 256 -c -
else
  echo "Warning: skipping zizmor checksum verification on unverified platform ${target}"
fi

tar -xzf "${tarball}" -C "${tmp_dir}" zizmor
mkdir -p "$(dirname "${out_file}")"
mv "${tmp_dir}/zizmor" "${out_file}"
chmod +x "${out_file}"

# Download succeeded and verified; keep the binary.
trap - EXIT HUP INT QUIT PIPE TERM
rm -rf "${tmp_dir}"
