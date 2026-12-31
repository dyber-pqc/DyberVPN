#!/usr/bin/env bash
# Print the container image tags a DyberVPN release should hold, one per line.
#
#   git ls-remote --tags --refs origin 'v*' | sed 's|.*refs/tags/v||' \
#     | scripts/image-tags.sh ghcr.io/dyber-pqc/dybervpn 0.3.0
#
# stdin lists the release versions that exist, without the leading "v"; the
# version being tagged counts whether or not it is in the list.
#
# Every release gets IMAGE:VERSION. A final release (no "-pre" suffix) also gets
# each rolling tag it is the newest final release for:
#   IMAGE:X.Y     newest X.Y.*
#   IMAGE:X       newest X.*
#   IMAGE:latest  newest overall
# so tagging a hotfix for an older line never moves :X or :latest backwards.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 IMAGE VERSION < existing-versions" >&2
  exit 2
fi
image=$1
version=$2

if [[ ! "$version" =~ ^[0-9]+(\.[0-9]+){2,3}(-[0-9A-Za-z.]+)?$ ]]; then
  echo "error: '$version' is not of the form X.Y.Z[.W][-pre]" >&2
  exit 1
fi

echo "${image}:${version}"
case "$version" in
  *-*) exit 0 ;;
esac

# Final versions only: a pre-release never holds a rolling tag.
finals=$( { grep -E '^[0-9]+(\.[0-9]+){2,3}$' || true; echo "$version"; } | sort -uV)

IFS=. read -r major minor _ <<<"$version"

# newest_of PATTERN: the newest final version matching the regex PATTERN
newest_of() {
  grep -E "$1" <<<"$finals" | tail -n 1
}

if [ "$(newest_of "^${major}\.${minor}\.")" = "$version" ]; then
  echo "${image}:${major}.${minor}"
fi
if [ "$(newest_of "^${major}\.")" = "$version" ]; then
  echo "${image}:${major}"
fi
if [ "$(newest_of '.')" = "$version" ]; then
  echo "${image}:latest"
fi
