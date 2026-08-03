#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

output_dir="${1:-$repo_root/dist}"
build_driver="${PEARL_CARGO:-cargo}"
targets="${PEARL_TARGETS:-x86_64-unknown-linux-musl:linux-x86_64 aarch64-unknown-linux-musl:linux-aarch64 x86_64-pc-windows-gnu:windows-x86_64-gnu}"

if ! command -v "$build_driver" >/dev/null 2>&1 && [[ ! -x "$build_driver" ]]; then
  echo "build driver not found: $build_driver" >&2
  echo "install cross and run with PEARL_CARGO=cross, or configure target linkers for cargo" >&2
  exit 1
fi

version="$(
  cargo metadata --format-version 1 --no-deps \
    | jq -r '.packages[] | select(.name == "pearl-cli") | .version'
)"
if [[ -z "$version" || "$version" == "null" ]]; then
  echo "failed to read pearl-cli version" >&2
  exit 1
fi

mkdir -p "$output_dir"
output_dir="$(cd "$output_dir" && pwd)"

find_tool() {
  local candidate
  for candidate in "$@"; do
    if command -v "$candidate" >/dev/null 2>&1; then
      command -v "$candidate"
      return 0
    fi
  done
  return 1
}

find_nix_tool() {
  local name="$1"
  local tool=""
  [[ -d /nix/store ]] || return 1
  tool="$(find /nix/store -maxdepth 3 -type f -path "*gcc-wrapper*/bin/$name" -perm -111 -print -quit 2>/dev/null || true)"
  if [[ -n "$tool" ]]; then
    echo "$tool"
    return 0
  fi
  find /nix/store -maxdepth 3 -type f -path "*/bin/$name" -perm -111 -print -quit 2>/dev/null
}

configure_cargo_target() {
  local target="$1"
  local cc=""
  local ar=""
  local pthread=""

  [[ "$build_driver" == "cargo" ]] || return 0

  case "$target" in
    x86_64-unknown-linux-musl)
      cc="${CC_x86_64_unknown_linux_musl:-}"
      [[ -n "$cc" ]] || cc="$(find_tool x86_64-linux-musl-gcc x86_64-unknown-linux-musl-gcc musl-gcc || true)"
      [[ -n "$cc" ]] || cc="$(find_nix_tool x86_64-unknown-linux-musl-gcc || true)"
      ar="${AR_x86_64_unknown_linux_musl:-}"
      [[ -n "$ar" ]] || ar="$(find_tool x86_64-linux-musl-ar x86_64-unknown-linux-musl-ar || true)"
      [[ -n "$ar" ]] || ar="$(find_nix_tool x86_64-unknown-linux-musl-ar || true)"
      [[ -n "$cc" ]] || return 0
      export CC_x86_64_unknown_linux_musl="$cc"
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$cc"
      [[ -z "$ar" ]] || export AR_x86_64_unknown_linux_musl="$ar"
      ;;
    aarch64-unknown-linux-musl)
      cc="${CC_aarch64_unknown_linux_musl:-}"
      [[ -n "$cc" ]] || cc="$(find_tool aarch64-linux-musl-gcc aarch64-unknown-linux-musl-gcc || true)"
      [[ -n "$cc" ]] || cc="$(find_nix_tool aarch64-unknown-linux-musl-gcc || true)"
      ar="${AR_aarch64_unknown_linux_musl:-}"
      [[ -n "$ar" ]] || ar="$(find_tool aarch64-linux-musl-ar aarch64-unknown-linux-musl-ar || true)"
      [[ -n "$ar" ]] || ar="$(find_nix_tool aarch64-unknown-linux-musl-ar || true)"
      [[ -n "$cc" ]] || return 0
      export CC_aarch64_unknown_linux_musl="$cc"
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$cc"
      [[ -z "$ar" ]] || export AR_aarch64_unknown_linux_musl="$ar"
      ;;
    x86_64-pc-windows-gnu)
      cc="${CC_x86_64_pc_windows_gnu:-}"
      [[ -n "$cc" ]] || cc="$(find_tool x86_64-w64-mingw32-gcc || true)"
      [[ -n "$cc" ]] || cc="$(find_nix_tool x86_64-w64-mingw32-gcc || true)"
      ar="${AR_x86_64_pc_windows_gnu:-}"
      [[ -n "$ar" ]] || ar="$(find_tool x86_64-w64-mingw32-ar || true)"
      [[ -n "$ar" ]] || ar="$(find_nix_tool x86_64-w64-mingw32-ar || true)"
      [[ -n "$cc" ]] || return 0
      export CC_x86_64_pc_windows_gnu="$cc"
      export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$cc"
      [[ -z "$ar" ]] || export AR_x86_64_pc_windows_gnu="$ar"
      export PATH="$(dirname "$cc"):$PATH"
      if [[ "$cc" == /nix/store/* && -z "${CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS:-}" ]]; then
        pthread="$(find /nix/store -maxdepth 3 -type f -path '*mingw_w64-pthreads*/lib/libpthread.a' -print -quit 2>/dev/null || true)"
        if [[ -n "$pthread" ]]; then
          export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-Lnative=$(dirname "$pthread")"
        fi
      fi
      ;;
  esac
}

for item in $targets; do
  target="${item%%:*}"
  label="${item#*:}"
  if [[ "$target" == "$label" ]]; then
    echo "invalid PEARL_TARGETS entry: $item; expected target:label" >&2
    exit 1
  fi

  echo "==> Packaging $target as $label"
  configure_cargo_target "$target"
  PEARL_CARGO="$build_driver" \
    bash scripts/package-release.sh "$target" "$output_dir" "$label"
done

(
  cd "$output_dir"
  archives=("pearl-${version}-"*.tar.gz "pearl-${version}-"*.zip)
  existing=()
  for archive in "${archives[@]}"; do
    [[ -f "$archive" ]] && existing+=("$archive")
  done
  if [[ "${#existing[@]}" -eq 0 ]]; then
    echo "no release archives were produced" >&2
    exit 1
  fi
  sha256sum "${existing[@]}" > SHA256SUMS
)

echo "==> Release archives"
sed 's/^/    /' "$output_dir/SHA256SUMS"
