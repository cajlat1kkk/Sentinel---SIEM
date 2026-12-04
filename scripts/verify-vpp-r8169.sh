#!/usr/bin/env bash
set -euo pipefail

bdf=0000:04:00.0
expected_vendor=0x10ec
expected_device=0x8168
dpdk_prefix=/opt/sentinel-vpp/dpdk-25.07
vpp_prefix=/opt/sentinel-vpp/25.10
vpp_service=vpp.service
bind_service=sentinel-vfio-bind.service
dpdk_group=sentinel-dpdk
sustain_seconds=${SUSTAIN_SECONDS:-60}
interval_seconds=10

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

pass() {
  printf 'PASS: %s\n' "$*"
}

for command in systemctl readelf ldd strings find stat id readlink sort grep sleep; do
  command -v "$command" >/dev/null || fail "missing command: $command"
done
[[ $sustain_seconds =~ ^[0-9]+$ ]] || fail "SUSTAIN_SECONDS must be a non-negative integer"

device_path=/sys/bus/pci/devices/$bdf
[[ -d $device_path ]] || fail "PCI device $bdf is absent"
[[ $(<"$device_path/vendor") == "$expected_vendor" ]] || fail "unexpected PCI vendor at $bdf"
[[ $(<"$device_path/device") == "$expected_device" ]] || fail "unexpected PCI device ID at $bdf"
[[ -L $device_path/driver ]] || fail "$bdf has no bound driver"
driver=$(basename "$(readlink -f "$device_path/driver")")
[[ $driver == vfio-pci ]] || fail "$bdf uses $driver instead of vfio-pci"

[[ -L $device_path/iommu_group ]] || fail "$bdf has no IOMMU group"
iommu_group_path=$(readlink -f "$device_path/iommu_group")
iommu_group=$(basename "$iommu_group_path")
mapfile -t group_devices < <(find "$iommu_group_path/devices" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)
(( ${#group_devices[@]} == 1 )) || fail "IOMMU group $iommu_group is not isolated: ${group_devices[*]}"
[[ ${group_devices[0]} == "$bdf" ]] || fail "unexpected device in IOMMU group $iommu_group"
pass "$bdf is isolated in IOMMU group $iommu_group and bound to vfio-pci"

vfio_node=/dev/vfio/$iommu_group
[[ -c $vfio_node ]] || fail "missing VFIO node $vfio_node"
[[ $(stat -Lc '%a' "$vfio_node") == 660 ]] || fail "$vfio_node mode is not 0660"
[[ $(stat -Lc '%G' "$vfio_node") == "$dpdk_group" ]] || fail "$vfio_node group is not $dpdk_group"
[[ -d /dev/hugepages ]] || fail "missing /dev/hugepages"
[[ $(stat -Lc '%a' /dev/hugepages) == 2770 ]] || fail "/dev/hugepages mode is not 2770"
[[ $(stat -Lc '%G' /dev/hugepages) == "$dpdk_group" ]] || fail "/dev/hugepages group is not $dpdk_group"
user_groups=" $(id -nG) "
[[ $user_groups == *" $dpdk_group "* ]] || fail "current user is not in $dpdk_group"
grep -Eq '^HugePages_Total:[[:space:]]+256$' /proc/meminfo || fail "expected 256 reserved hugepages"
grep -Eq '(^| )intel_iommu=on( |$)' /proc/cmdline || fail "intel_iommu=on is absent from the running kernel command line"
grep -Eq '(^| )hugepagesz=2M( |$)' /proc/cmdline || fail "hugepagesz=2M is absent from the running kernel command line"
grep -Eq '(^| )hugepages=256( |$)' /proc/cmdline || fail "hugepages=256 is absent from the running kernel command line"
pass "VFIO and hugepage ownership, modes and boot arguments are correct"

systemctl is-enabled --quiet "$vpp_service" || fail "$vpp_service is not enabled"
systemctl is-enabled --quiet "$bind_service" || fail "$bind_service is not enabled"
systemctl is-active --quiet "$bind_service" || fail "$bind_service is not active"
systemctl is-active --quiet "$vpp_service" || fail "$vpp_service is not active"
[[ $(systemctl show -p User --value "$vpp_service") != root ]] || fail "$vpp_service runs as root"
[[ $(systemctl show -p ProtectHome --value "$vpp_service") == yes ]] || fail "$vpp_service lost ProtectHome=yes"
[[ $(systemctl show -p PrivateDevices --value "$vpp_service") == no ]] || fail "$vpp_service cannot see VFIO devices"
[[ $(systemctl show -p LimitMEMLOCK --value "$vpp_service") == infinity ]] || fail "$vpp_service memlock limit is not infinity"
supplementary_groups=$(systemctl show -p SupplementaryGroups --value "$vpp_service")
grep -qw "$dpdk_group" <<<"$supplementary_groups" || fail "$vpp_service lacks supplementary group $dpdk_group"

eal=$dpdk_prefix/lib/librte_eal.so.25.2
plugin=$vpp_prefix/lib/vpp_plugins/dpdk_plugin.so
pmd_dir=$dpdk_prefix/lib/dpdk/pmds-25.2
r8169_pmd=$pmd_dir/librte_net_r8169.so.25.2
for path in "$eal" "$plugin" "$r8169_pmd"; do
  [[ -e $path ]] || fail "missing ELF object: $path"
done
expected_pmd_path=$pmd_dir
eal_strings=$(strings "$eal")
grep -Fxq "$expected_pmd_path" <<<"$eal_strings" || fail "EAL does not embed the installed PMD path"
if grep -Fq '/home/ilya/Siem-desktop/.dev/dpdk-25.07-install' <<<"$eal_strings"; then
  fail "EAL still embeds the obsolete home-directory PMD path"
fi
plugin_dynamic=$(readelf -d "$plugin")
grep -Fq "$dpdk_prefix/lib" <<<"$plugin_dynamic" || fail "dpdk_plugin.so RUNPATH lacks the DPDK prefix"
dependencies=$(LD_LIBRARY_PATH="$dpdk_prefix/lib:$vpp_prefix/lib" ldd "$plugin")
grep -Fq 'not found' <<<"$dependencies" && fail "unresolved dependency in $plugin"
pmd_count=0
while IFS= read -r object; do
  dependencies=$(LD_LIBRARY_PATH="$dpdk_prefix/lib:$vpp_prefix/lib" ldd "$object")
  grep -Fq 'not found' <<<"$dependencies" && fail "unresolved dependency in $object"
  pmd_count=$((pmd_count + 1))
done < <(find "$pmd_dir" -maxdepth 1 \( -type f -o -type l \) -name '*.so*' \
  -exec readlink -f {} \; | sort -u)
(( pmd_count == 140 )) || fail "expected 140 unique PMD objects, found $pmd_count"
pass "EAL path, plugin RUNPATH and all $pmd_count PMD dependency trees are correct"

vppctl=$vpp_prefix/bin/vppctl
socket=/run/vpp/cli.sock
[[ -x $vppctl ]] || fail "missing vppctl: $vppctl"
[[ -S $socket ]] || fail "missing VPP CLI socket: $socket"
plugins=$("$vppctl" -s "$socket" show plugins)
grep -Fq 'dpdk_plugin.so' <<<"$plugins" || fail "DPDK plugin is not loaded"
hardware=$("$vppctl" -s "$socket" show hardware-interfaces)
grep -Fq 'GigabitEthernet4/0/0' <<<"$hardware" || fail "RTL8168 VPP interface is absent"
grep -Fq 'device 10ec:8168' <<<"$hardware" || fail "VPP hardware output lacks PCI ID 10ec:8168"
grep -Fq '0000:04:00.00' <<<"$hardware" || fail "VPP hardware output lacks PCI address $bdf"
grep -Eq '0[[:space:]]+main \(0\)[[:space:]]+polling' <<<"$hardware" || fail "R8169 RX queue is not in polling mode"
runtime=$("$vppctl" -s "$socket" show runtime)
grep -Eq '^dpdk-input[[:space:]]+polling' <<<"$runtime" || fail "dpdk-input is not polling"
logging=$("$vppctl" -s "$socket" show logging)
grep -Fq 'EAL init args:' <<<"$logging" || fail "instrumented EAL arguments are absent from VPP logging"
grep -Fq -- '-a 0000:04:00.0' <<<"$logging" || fail "actual EAL arguments do not select $bdf"

main_pid=$(systemctl show -p MainPID --value "$vpp_service")
[[ $main_pid =~ ^[1-9][0-9]*$ ]] || fail "invalid VPP MainPID: $main_pid"
grep -Fq "$r8169_pmd" "/proc/$main_pid/maps" || fail "R8169 PMD is not mapped into the VPP process"
grep -Fq "$pmd_dir/librte_bus_pci.so.25.2" "/proc/$main_pid/maps" || fail "PCI bus PMD is not mapped into the VPP process"
pass "VPP loaded DPDK, PCI bus and R8169 PMD; the RTL8168 RX queue is polling"

baseline_pid=$main_pid
baseline_restarts=$(systemctl show -p NRestarts --value "$vpp_service")
elapsed=0
while (( elapsed < sustain_seconds )); do
  remaining=$((sustain_seconds - elapsed))
  sleep_for=$interval_seconds
  (( remaining < sleep_for )) && sleep_for=$remaining
  sleep "$sleep_for"
  elapsed=$((elapsed + sleep_for))
  systemctl is-active --quiet "$vpp_service" || fail "$vpp_service stopped during sustained verification"
  [[ $(systemctl show -p MainPID --value "$vpp_service") == "$baseline_pid" ]] || fail "VPP PID changed during sustained verification"
  [[ $(systemctl show -p NRestarts --value "$vpp_service") == "$baseline_restarts" ]] || fail "VPP restarted during sustained verification"
  printf 'SUSTAIN: %d/%d seconds\n' "$elapsed" "$sustain_seconds"
done

pass "sustained verification passed; PID=$baseline_pid NRestarts=$baseline_restarts"
printf '%s\n' "$hardware"
