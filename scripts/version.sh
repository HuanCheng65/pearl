#!/usr/bin/env bash
# Reads or sets the one version number, which lives in three files.
#
# Without arguments it prints the version and fails if the three disagree —
# which is what a release has to check, because a tag that names one version
# while the binaries name another is worse than no release at all.
#
# With a version argument it sets all three and refreshes the lockfile.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

cargo_toml="Cargo.toml"
signal_package="pearl-signal/package.json"
signal_source="pearl-signal/src/index.ts"

read_cargo() {
  sed -n 's/^version = "\(.*\)"$/\1/p' "$cargo_toml" | head -1
}

read_package() {
  sed -n 's/^  "version": "\(.*\)",$/\1/p' "$signal_package" | head -1
}

# The service reports its own version on /health, so an operator can tell which
# build is answering without guessing from behaviour.
read_signal() {
  sed -n 's/.*service: "pearl-signal", version: "\([^"]*\)".*/\1/p' "$signal_source" | head -1
}

if [[ $# -eq 0 ]]; then
  cargo_version="$(read_cargo)"
  package_version="$(read_package)"
  signal_version="$(read_signal)"
  if [[ -z "$cargo_version" || -z "$package_version" || -z "$signal_version" ]]; then
    echo "could not read the version from every file" >&2
    printf 'cargo=%s package=%s signal=%s\n' \
      "$cargo_version" "$package_version" "$signal_version" >&2
    exit 1
  fi
  if [[ "$cargo_version" != "$package_version" || "$cargo_version" != "$signal_version" ]]; then
    echo "the version differs between files:" >&2
    printf '  %-28s %s\n' "$cargo_toml" "$cargo_version" >&2
    printf '  %-28s %s\n' "$signal_package" "$package_version" >&2
    printf '  %-28s %s\n' "$signal_source" "$signal_version" >&2
    echo "run scripts/version.sh <version> to set all three" >&2
    exit 1
  fi
  echo "$cargo_version"
  exit 0
fi

if [[ $# -ne 1 ]]; then
  echo "usage: scripts/version.sh [<version>]" >&2
  exit 1
fi

version="$1"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "not a version: $version" >&2
  exit 1
fi

# Only the workspace version, which is the first `version = ` in the file.
awk -v version="$version" '
  !done && /^version = "/ { print "version = \"" version "\""; done = 1; next }
  { print }
' "$cargo_toml" > "$cargo_toml.tmp"
mv "$cargo_toml.tmp" "$cargo_toml"

awk -v version="$version" '
  !done && /^  "version": "/ { print "  \"version\": \"" version "\","; done = 1; next }
  { print }
' "$signal_package" > "$signal_package.tmp"
mv "$signal_package.tmp" "$signal_package"

sed -i.bak "s/service: \"pearl-signal\", version: \"[^\"]*\"/service: \"pearl-signal\", version: \"$version\"/" "$signal_source"
rm -f "$signal_source.bak"

cargo update --workspace --quiet

echo "set version to $version"
"$0"
echo
echo "next:"
echo "  git commit -a -m \"chore: release $version\""
echo "  git tag v$version"
echo "  git push origin main --tags"
