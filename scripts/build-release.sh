#!/usr/bin/env bash
# Build a stripped, size-optimized BloodScan release binary.
#
# Usage: scripts/build-release.sh [OUTPUT]
#
# OUTPUT defaults to <repo>/dist/bloodscan. A relative OUTPUT is resolved
# against the caller's current working directory. The script works from any
# working directory; sources are always read from the repository root.
set -euo pipefail

usage() {
  printf 'usage: %s [OUTPUT]\n' "${0##*/}" >&2
}

if [ "$#" -gt 1 ]; then
  usage
  exit 2
fi

script_dir=$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(CDPATH= cd "$script_dir/.." && pwd)

if ! command -v blood >/dev/null 2>&1; then
  printf 'error: blood toolchain not found in PATH (expected Blood 0.0.26)\n' >&2
  exit 127
fi

if [ "$#" -eq 1 ]; then
  out_arg=$1
  if [ -z "$out_arg" ]; then
    printf 'error: OUTPUT must not be empty\n' >&2
    exit 2
  fi
  case "$out_arg" in
    /*) out=$out_arg ;;
    *) out=$PWD/$out_arg ;;
  esac
else
  out=$repo_root/dist/bloodscan
fi

if [ -d "$out" ]; then
  printf 'error: output path is a directory: %s\n' "$out" >&2
  exit 2
fi

out_parent=$(dirname "$out")
mkdir -p "$out_parent"
out_parent=$(CDPATH= cd "$out_parent" && pwd)
out=$out_parent/$(basename "$out")

# Release builds default to the x86-64-v3 CPU on Linux, which requires AVX2.
# Build portable x86-64 code for release artifacts unless the caller overrides
# BLOOD_CPU (for example, BLOOD_CPU=native for a local build).
if [ "$(uname -s)" = "Linux" ] && [ "$(uname -m)" = "x86_64" ] && [ -z "${BLOOD_CPU:-}" ]; then
  BLOOD_CPU=generic
  export BLOOD_CPU
fi

tmpdir=$(mktemp -d "$out_parent/.bloodscan-build.XXXXXX")
cleanup() {
  rm -rf "$tmpdir"
}
trap cleanup EXIT

bin=$tmpdir/bloodscan
(
  cd "$repo_root"
  blood build bloodscan.main --release --opt=z -o "$bin"
)

# Detect the executable format from its magic bytes so the same script selects
# the right strip flags on Linux ELF and macOS Mach-O hosts.
magic=$(od -An -tx1 -N4 "$bin" | tr -d ' \n')
strip_tool=
if command -v strip >/dev/null 2>&1; then
  strip_tool=strip
elif command -v llvm-strip >/dev/null 2>&1; then
  strip_tool=llvm-strip
fi

if [ -z "$strip_tool" ]; then
  printf 'warning: no strip/llvm-strip found; leaving binary unstripped\n' >&2
else
  case "$magic" in
    7f454c46)
      "$strip_tool" --strip-all "$bin"
      ;;
    cffaedfe|cefaedfe|feedfacf|feedface|cafebabe|cafebabf)
      "$strip_tool" -x "$bin"
      # Apple silicon requires a valid code signature; re-sign ad hoc after
      # stripping modifies a previously signed Mach-O executable.
      if [ "$(uname -s)" = "Darwin" ] && command -v codesign >/dev/null 2>&1; then
        codesign --force --sign - "$bin" >/dev/null 2>&1
      fi
      ;;
    *)
      printf 'warning: unrecognized executable format (magic %s); not stripping\n' "$magic" >&2
      ;;
  esac
fi

chmod 0755 "$bin"

version=$("$bin" --version)
if [ -z "$version" ]; then
  printf 'error: built binary did not report a version\n' >&2
  exit 1
fi

size=$(wc -c < "$bin" | tr -d '[:space:]')
if command -v sha256sum >/dev/null 2>&1; then
  sha256=$(sha256sum "$bin" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  sha256=$(shasum -a 256 "$bin" | awk '{print $1}')
else
  printf 'error: no SHA-256 tool (sha256sum or shasum) found\n' >&2
  exit 1
fi

mv -f "$bin" "$out"
printf 'built: %s\n' "$out"
printf 'size: %s bytes\n' "$size"
printf 'sha256: %s\n' "$sha256"
printf 'version: %s\n' "$version"
