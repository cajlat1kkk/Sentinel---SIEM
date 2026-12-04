#!/usr/bin/env bash
# Build only the flowprobe plugin in the existing VPP 25.10 SDK build.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source_dir=${1:-"$root/.dev/vpp-source/vpp-25.10"}
build_dir=${2:-"$root/.dev/vpp-dpdk-25.07-build"}
patch_file="$root/scripts/vpp-25.10-flowprobe-local.patch"
test -f "$build_dir/CMakeCache.txt"
if patch --dry-run --forward -p1 -d "$source_dir" < "$patch_file" >/dev/null; then
  patch --forward -p1 -d "$source_dir" < "$patch_file"
else
  patch --dry-run --reverse -p1 -d "$source_dir" < "$patch_file" >/dev/null || {
    echo 'Source does not match the VPP 25.10 local flowprobe patch' >&2
    exit 1
  }
fi
cp "$root/packaging/vpp/sentinel_local.c" "$source_dir/src/plugins/flowprobe/sentinel_local.c"
cmake -S "$source_dir/src" -B "$build_dir" -DVPP_PLUGINS=dpdk,flowprobe
cmake --build "$build_dir" --target flowprobe_plugin --parallel 4
patchelf --remove-rpath "$build_dir/lib/vpp_plugins/flowprobe_plugin.so"
printf 'Built (not installed): %s/lib/vpp_plugins/flowprobe_plugin.so\n' "$build_dir"
