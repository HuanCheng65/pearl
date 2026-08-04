#!/usr/bin/env bash
# Deploys the signaling Worker, telling it which version it is.
#
# The version is read from the one place the repository keeps it rather than
# written down a second time, so a deployed service can never claim to be a
# version that does not exist. Any extra arguments go through to wrangler.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

version="$(
  cargo metadata --format-version 1 --no-deps \
    | jq -r '.packages[] | select(.name == "pearl-cli") | .version'
)"
if [[ -z "$version" || "$version" == "null" ]]; then
  echo "could not read the version from the workspace" >&2
  exit 1
fi

cd pearl-signal
echo "Deploying pearl-signal $version"
exec pnpm exec wrangler deploy --var "PEARL_VERSION:$version" "$@"
