#!/usr/bin/env python3
"""Install the reviewed local flowprobe plugin into the EXISTING vpp.service.

Requires root. Backups and a rollback script are created before system changes.
No interface binding, Linux network configuration or route commands are used.
"""
import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VPPCTL = "/opt/sentinel-vpp/25.10/bin/vppctl"
CONFIG = Path("/etc/vpp/startup.conf")
PLUGIN = Path("/opt/sentinel-vpp/25.10/lib/vpp_plugins/flowprobe_plugin.so")
CLI = Path("/etc/vpp/sentinel-radar.cli")


def run(argv):
    subprocess.run(list(map(str, argv)), check=True)


def install_file(source, target):
    # Destination is replaced atomically; no existing symlink is followed.
    fd, temp = tempfile.mkstemp(prefix=".sentinel-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(Path(source).read_bytes())
            out.flush()
            os.fsync(out.fileno())
        os.chmod(temp, 0o644)
        os.replace(temp, target)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plugin", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run with sudo after reviewing the plugin, radar.cli and this installer")
    if args.plugin.read_bytes()[:4] != b"\x7fELF":
        raise SystemExit("Expected a built VPP 25.10 ELF plugin")
    device = Path("/sys/bus/pci/devices/0000:04:00.0")
    if device.joinpath("vendor").read_text().strip() != "0x10ec" or device.joinpath("device").read_text().strip() != "0x8168":
        raise SystemExit("Expected RTL8168 at 0000:04:00.0")
    original = CONFIG.read_text()
    if re.search(r"\b(?:exec|startup-config)\s+", original):
        raise SystemExit("Existing startup CLI script: merge manually; refusing to replace it")
    if PLUGIN.exists() or CLI.exists() or "flowprobe_plugin.so" in original:
        raise SystemExit("Existing flowprobe deployment: refusing to overwrite; review or roll back first")
    # Conservative editing: only the known dpdk plugin stanza and unix block.
    candidate, count = re.subn(r"(plugin\s+dpdk_plugin\.so\s*\{\s*enable\s*\})",
                              r"\1\n  plugin flowprobe_plugin.so { enable }", original)
    if count != 1:
        raise SystemExit("Could not identify the existing DPDK stanza")
    candidate, count = re.subn(r"(\bunix\s*\{)", r"\1\n  exec /etc/vpp/sentinel-radar.cli", candidate)
    if count != 1:
        raise SystemExit("Could not identify the unix stanza")
    run(["bash", ROOT / "scripts/verify-vpp-r8169.sh"])
    backup_root = Path("/var/backups/sentinel-vpp")
    backup_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = Path(tempfile.mkdtemp(prefix=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-radar-"), dir=backup_root))
    shutil.copy2(CONFIG, backup / "startup.conf")
    (backup / "startup.conf.new").write_text(candidate)
    # Paths are fixed or generated under a root-only backup directory.
    (backup / "rollback.sh").write_text("#!/bin/bash\nset -euo pipefail\n"
        "systemctl stop vpp.service\n"
        f"cp -a '{backup}/startup.conf' /etc/vpp/startup.conf\n"
        f"rm -f '{PLUGIN}' '{CLI}'\n"
        "systemctl start vpp.service\n")
    (backup / "rollback.sh").chmod(0o700)
    print(f"Backup and rollback: {backup}", flush=True)
    try:
        install_file(args.plugin, PLUGIN)
        install_file(ROOT / "packaging/vpp/radar.cli", CLI)
        install_file(backup / "startup.conf.new", CONFIG)
        run(["systemctl", "restart", "vpp.service"])
        run(["bash", ROOT / "scripts/verify-vpp-r8169.sh"])
        base = [VPPCTL, "-s", "/run/vpp/cli.sock"]
        local = subprocess.check_output([*base, "show", "sentinel", "flowprobe", "local"], text=True)
        feature = subprocess.check_output([*base, "show", "flowprobe", "feature"], text=True)
        if "enabled 1" not in local or "GigabitEthernet4/0/0" not in feature:
            raise RuntimeError("Local export/RTL8168 feature did not activate")
        print(local, feature)
        print("Installed. Packet visibility still requires SPAN/TAP and an enabled Sentinel radar receiver.")
    except BaseException:
        print("Deployment failed; restoring previous VPP configuration", flush=True)
        run(["bash", backup / "rollback.sh"])
        raise


if __name__ == "__main__":
    main()
