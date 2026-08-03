#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

target="${1:-$(rustc -vV | awk '$1 == "host:" { print $2 }')}"
output_dir="${2:-$repo_root/dist}"
label="${3:-}"
build_driver="${PEARL_CARGO:-cargo}"

if [[ -z "$label" ]]; then
  case "$target" in
    x86_64-unknown-linux-gnu) label="linux-x86_64" ;;
    aarch64-unknown-linux-gnu) label="linux-aarch64" ;;
    x86_64-unknown-linux-musl) label="linux-x86_64" ;;
    aarch64-unknown-linux-musl) label="linux-aarch64" ;;
    x86_64-apple-darwin) label="macos-x86_64" ;;
    aarch64-apple-darwin) label="macos-aarch64" ;;
    x86_64-pc-windows-msvc) label="windows-x86_64" ;;
    *) label="$target" ;;
  esac
fi

version="$(
  cargo metadata --format-version 1 --no-deps \
    | jq -r '.packages[] | select(.name == "pearl-cli") | .version'
)"
if [[ -z "$version" || "$version" == "null" ]]; then
  echo "failed to read pearl-cli version" >&2
  exit 1
fi

binary="pearl"
if [[ "$target" == *windows* ]]; then
  binary="pearl.exe"
fi

archive_name="pearl-${version}-${label}"
mkdir -p "$output_dir"
output_dir="$(cd "$output_dir" && pwd)"
staging="$(mktemp -d)"
trap 'rm -r -- "$staging"' EXIT
package_dir="$staging/$archive_name"
mkdir -p "$package_dir"

"$build_driver" build --release --locked -p pearl-cli --bin pearl --target "$target"
install -m 755 "target/$target/release/$binary" "$package_dir/$binary"
install -m 644 README.md "$package_dir/README.md"

if [[ "$target" == *windows* ]]; then
  archive_file="$archive_name.zip"
  (
    cd "$staging"
    zip -qr "$output_dir/$archive_file" "$archive_name"
  )
else
  archive_file="$archive_name.tar.gz"
  tar -C "$staging" -czf "$output_dir/$archive_file" "$archive_name"
fi
(
  cd "$output_dir"
  sha256sum "$archive_file" > "$archive_file.sha256"
)

echo "$output_dir/$archive_file"
