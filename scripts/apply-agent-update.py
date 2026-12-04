#!/usr/bin/env python3
"""Apply a staged signed Sentinel agent update on Linux with health-check rollback."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time


def install_package(path: Path):
    name = path.name.lower()
    if name.endswith(".deb"):
        subprocess.run(["dpkg", "-i", str(path)], check=True)
    elif name.endswith(".pkg.tar.zst") or name.endswith(".pkg.tar.xz"):
        subprocess.run(["pacman", "-U", "--noconfirm", str(path)], check=True)
    else:
        raise RuntimeError(f"Unsupported package format: {path.name}")


def write_result(path: Path, ok: bool, sequence: int, rolled_back: bool, error: str = ""):
    path.write_text(
        json.dumps({"ok": ok, "sequence": sequence, "rolled_back": rolled_back, "error": error}, indent=2),
        encoding="utf-8",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/sentinel-agent"))
    parser.add_argument("--public-key", type=Path, default=Path("/etc/sentinel-agent/update.pub"))
    parser.add_argument("--verify-bin", default="/usr/bin/siem-update-verify")
    parser.add_argument("--service", default="sentinel-agent.service")
    parser.add_argument("--wait-seconds", type=int, default=120)
    args = parser.parse_args()

    upd_dir = args.state_dir / "update"
    ready_file = upd_dir / "ready.json"
    healthy_file = upd_dir / "healthy"
    result_file = upd_dir / "result.json"
    rollback_dir = upd_dir / "rollback"
    rollback_dir.mkdir(parents=True, exist_ok=True)

    if not ready_file.is_file():
        return 0

    ready = json.loads(ready_file.read_text(encoding="utf-8"))
    pkg = Path(ready["package"])
    manifest = Path(ready["manifest"])
    signature = Path(ready["signature"])
    sequence = int(ready.get("sequence", 0))

    try:
        subprocess.run(
            [
                args.verify_bin,
                "--manifest", str(manifest),
                "--signature", str(signature),
                "--public-key", str(args.public_key),
                "--package", str(pkg),
                "--minimum-sequence", "0",
            ],
            check=True,
        )
    except Exception as exc:
        ready_file.unlink(missing_ok=True)
        write_result(result_file, False, sequence, False, f"Verification failed: {exc}")
        return 1

    ready_file.unlink(missing_ok=True)
    healthy_file.unlink(missing_ok=True)

    rollback_pkgs = sorted(rollback_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
    rollback_pkg = rollback_pkgs[0] if rollback_pkgs else None

    error_msg = ""
    installed_ok = False
    try:
        install_package(pkg)
        subprocess.run(["systemctl", "restart", args.service], check=True)
        deadline = time.monotonic() + max(1, args.wait_seconds)
        while time.monotonic() < deadline:
            if healthy_file.is_file():
                installed_ok = True
                break
            time.sleep(0.25)
        if not installed_ok:
            error_msg = f"Agent did not report healthy within {args.wait_seconds}s"
    except Exception as exc:
        error_msg = str(exc)

    if installed_ok:
        for old in rollback_dir.iterdir():
            old.unlink(missing_ok=True)
        shutil.copy2(pkg, rollback_dir / pkg.name)
        write_result(result_file, True, sequence, False)
        return 0

    rolled_back = False
    if rollback_pkg and rollback_pkg.is_file():
        try:
            install_package(rollback_pkg)
            subprocess.run(["systemctl", "restart", args.service], check=False)
            rolled_back = True
        except Exception as rb_exc:
            error_msg += f"; rollback failed: {rb_exc}"

    write_result(result_file, False, sequence, rolled_back, error_msg)
    return 1


if __name__ == "__main__":
    sys.exit(main())

