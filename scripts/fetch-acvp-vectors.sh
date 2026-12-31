#!/usr/bin/env bash
# Download the NIST ACVP test vectors for ML-KEM (FIPS 203) and ML-DSA (FIPS 204).
#
# The files come straight from NIST's ACVP-Server repository at a pinned
# commit, and every file is checked against the SHA-256 recorded below, so
# a run is reproducible and the vectors cannot be swapped silently.
#
# Usage: scripts/fetch-acvp-vectors.sh [DEST_DIR]   (default: target/acvp-vectors)
#
# Then:  cargo test -p dybervpn-protocol --test nist_acvp -- --nocapture
#   or:  dybervpn self-test --acvp-dir target/acvp-vectors
set -euo pipefail

ACVP_COMMIT=3adf0837732eab0f801b387692b2db2166687208
BASE="https://raw.githubusercontent.com/usnistgov/ACVP-Server/${ACVP_COMMIT}/gen-val/json-files"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dest="${1:-${repo_root}/target/acvp-vectors}"
mkdir -p "$dest"

# name  sha256 of <name>/internalProjection.json
files=(
  "ML-KEM-keyGen-FIPS203      1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713"
  "ML-KEM-encapDecap-FIPS203  42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055"
  "ML-DSA-keyGen-FIPS204      d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c"
  "ML-DSA-sigGen-FIPS204      ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6"
  "ML-DSA-sigVer-FIPS204      4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a"
)

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

for entry in "${files[@]}"; do
  read -r name want <<<"$entry"
  out="${dest}/${name}.json"
  if [[ -f "$out" && "$(sha256 "$out")" == "$want" ]]; then
    echo "ok (cached)  ${name}"
    continue
  fi
  tmp="${out}.part"
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --retry 3 --output "$tmp" "${BASE}/${name}/internalProjection.json"
  got="$(sha256 "$tmp")"
  if [[ "$got" != "$want" ]]; then
    rm -f "$tmp"
    echo "SHA-256 mismatch for ${name}: got ${got}, want ${want}" >&2
    exit 1
  fi
  mv "$tmp" "$out"
  echo "ok           ${name}"
done

echo "NIST ACVP vectors (ACVP-Server ${ACVP_COMMIT}) are in ${dest}"
