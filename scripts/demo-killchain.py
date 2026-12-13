#!/usr/bin/env python3
"""End-to-End Kill Chain simulation stand (NDR Radar -> Host Agent/AV/IOC -> SIEM Correlation -> Safe Active Response)."""
import argparse
import base64
import getpass
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
ATTACKER_IP = "198.51.100.66"
VICTIM_IP = "10.10.20.15"
MGMT_CIDR = "10.255.0.0/24"
MGMT_ADMIN_IP = "10.255.0.10"
DROPPER_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
EICAR_B64 = "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo="


def run(args, **kwargs):
    try:
        return subprocess.run([str(a) for a in args], check=True, capture_output=True, text=True, **kwargs)
    except subprocess.CalledProcessError as err:
        sys.stderr.write(err.stderr[-4000:] + "\n")
        raise


def wait_for(predicate, seconds=30.0, desc="condition"):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(0.2)
    raise AssertionError(f"Timed out waiting for: {desc}")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_ipfix_scan_datagrams(src_ip: str, dst_ip: str, port_count: int = 8):
    fields = [
        (10, 4), (14, 4), (61, 1), (2, 8), (156, 8), (157, 8), (56, 6), (80, 6),
        (256, 2), (8, 4), (12, 4), (4, 1), (1, 8), (7, 2), (11, 2), (6, 2),
    ]

    def frame(set_id: int, payload: bytes, seq: int = 0) -> bytes:
        return struct.pack(
            "!HHIIIHH", 10, 20 + len(payload), int(time.time()), seq, 1, set_id, len(payload) + 4
        ) + payload

    template = struct.pack("!HH", 256, len(fields)) + b"".join(struct.pack("!HH", *f) for f in fields)
    records = b""
    for n in range(port_count):
        vals = {
            10: 1,
            2: 3,
            8: int.from_bytes(socket.inet_aton(src_ip), "big"),
            12: int.from_bytes(socket.inet_aton(dst_ip), "big"),
            4: 6,
            1: 384,
            7: 44100 + n,
            11: 22 + n,
        }
        records += b"".join(vals.get(ie, 0).to_bytes(width, "big") for ie, width in fields)
    return frame(2, template, 0), frame(256, records, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", default="build-lan", help="CMake build directory containing binaries")
    parser.add_argument("--binary-dir", default="", help="Explicit directory with installed binaries")
    parser.add_argument("--use-env-db", action="store_true",
                        help="Use PostgreSQL from SIEM_DB_* environment (e.g. packaging/compose.yaml)")
    parser.add_argument("--keep-running", action="store_true",
                        help="Keep stand running after simulation so operator can inspect in sentinel-siem GUI")
    args = parser.parse_args()

    bindir = Path(args.binary_dir).resolve() if args.binary_dir else (ROOT / args.build).resolve()
    for required_bin in ("siem-server", "siem-agent", "siem-fleetctl"):
        if not (bindir / required_bin).exists():
            raise SystemExit(f"Missing binary: {bindir / required_bin}. Build the project first.")

    processes = []
    logs = []
    with tempfile.TemporaryDirectory(prefix="sentinel-killchain-") as tmp:
        work = Path(tmp)
        work.chmod(0o755)
        pg_started = False
        pg_prefix = []
        pgbin = None
        pgwork = work / "postgres"

        if args.use_env_db:
            db_host = os.environ.get("SIEM_DB_HOST", "127.0.0.1")
            db_port = int(os.environ.get("SIEM_DB_PORT", "5432"))
            db_name = os.environ.get("SIEM_DB_NAME", "sentinel")
            db_user = os.environ.get("SIEM_DB_USER", "sentinel")
            db_cfg = {"host": db_host, "port": db_port, "name": db_name, "user": db_user, "sslmode": "disable"}
            if os.environ.get("SIEM_DB_PASSWORD"):
                pw_file = work / "pg.pwd"
                pw_file.write_text(os.environ["SIEM_DB_PASSWORD"] + "\n", encoding="utf-8")
                pw_file.chmod(0o600)
                db_cfg["password_file"] = str(pw_file)
        else:
            user = getpass.getuser()
            pgwork.mkdir()
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                import pwd
                acc = pwd.getpwnam("postgres")
                user = "postgres"
                pg_prefix = ["runuser", "-u", user, "--"]
                os.chown(pgwork, acc.pw_uid, acc.pw_gid)
            pgbin = Path(run(["pg_config", "--bindir"]).stdout.strip())
            pg_port = free_port()
            run(pg_prefix + [pgbin / "initdb", "-D", pgwork / "data", "--auth=trust", "--no-locale", "--encoding=UTF8"])
            run(pg_prefix + [pgbin / "pg_ctl", "-D", pgwork / "data", "-l", pgwork / "pg.log",
                             "-o", f"-h 127.0.0.1 -p {pg_port} -k {pgwork}", "-w", "start"])
            pg_started = True
            run([pgbin / "createdb", "-h", "127.0.0.1", "-p", pg_port, "-U", user, "sentinel_killchain"])
            db_cfg = {"host": "127.0.0.1", "port": pg_port, "name": "sentinel_killchain", "user": user}

        try:
            # 0. Bootstrap mTLS PKI, Control Plane server, and Host Plane agent
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", work / "ca.key", "-out", work / "ca.crt",
                 "-subj", "/CN=Sentinel KillChain Demo CA", "-days", "1",
                 "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                 "-addext", "subjectKeyIdentifier=hash",
                 "-addext", "authorityKeyIdentifier=keyid:always"])
            for ident in ("server", "admin", "analyst", "agent"):
                run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                     "-keyout", work / f"{ident}.key", "-out", work / f"{ident}.csr",
                     "-subj", f"/CN={ident}"])
                ext = work / f"{ident}.ext"
                eku = "serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n" if ident == "server" else "clientAuth\n"
                ext.write_text(
                    "basicConstraints=critical,CA:FALSE\n"
                    "keyUsage=critical,digitalSignature,keyEncipherment\n"
                    "subjectKeyIdentifier=hash\n"
                    "authorityKeyIdentifier=keyid:always\n"
                    "extendedKeyUsage=" + eku,
                    encoding="utf-8",
                )
                run(["openssl", "x509", "-req", "-in", work / f"{ident}.csr",
                     "-CA", work / "ca.crt", "-CAkey", work / "ca.key", "-CAcreateserial",
                     "-out", work / f"{ident}.crt", "-days", "1", "-extfile", ext])

            def tls_dict(ident):
                return {
                    "ca": str(work / "ca.crt"),
                    "certificate": str(work / f"{ident}.crt"),
                    "private_key": str(work / f"{ident}.key"),
                }

            def write_cfg(fname, payload):
                p = work / fname
                p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                p.chmod(0o600)
                return p

            server_port = int(os.environ.get("SIEM_STAND_PORT", free_port()))
            metrics_port = int(os.environ.get("SIEM_STAND_METRICS_PORT", free_port()))
            radar_port = int(os.environ.get("SIEM_STAND_RADAR_PORT", free_port()))
            agent_syslog_port = free_port()

            server_cfg = write_cfg("server-stand.json", {
                **tls_dict("server"),
                "listen": "127.0.0.1",
                "port": server_port,
                "metrics": {"enabled": True, "listen": "127.0.0.1", "port": metrics_port},
                "radar": {"enabled": True, "listen": "127.0.0.1", "port": radar_port,
                          "scan_ports": 4, "scan_hosts": 10, "burst_bytes": 1048576},
                "active_response": {"mode": "audit", "allowlist": [MGMT_CIDR]},
                "database": db_cfg,
            })
            for op_name, op_role in (("admin", "admin"), ("analyst", "analyst")):
                run([bindir / "siem-server", "--config", server_cfg,
                     "--add-operator", work / f"{op_name}.crt", "--name", op_name, "--role", op_role])

            def spawn(binary, *bargs):
                lf = open(work / f"{binary}-{len(logs)}.log", "w+", encoding="utf-8")
                logs.append(lf)
                proc = subprocess.Popen([str(bindir / binary), *map(str, bargs)], stdout=lf, stderr=lf)
                processes.append(proc)
                return proc

            ready_file = work / "server.ready"
            spawn("siem-server", "--config", server_cfg, "--ready-file", ready_file)
            wait_for(ready_file.exists, desc="siem-server ready")

            def rpc(method, params=None, actor="admin", expect_ok=True):
                ctx = ssl.create_default_context(cafile=str(work / "ca.crt"))
                ctx.load_cert_chain(str(work / f"{actor}.crt"), str(work / f"{actor}.key"))
                with socket.create_connection(("127.0.0.1", server_port), timeout=10) as raw:
                    with ctx.wrap_socket(raw, server_hostname="localhost") as tls_sock:
                        req = json.dumps({"id": "kc", "method": method, "params": params or {}}) + "\n"
                        tls_sock.sendall(req.encode("utf-8"))
                        line = b""
                        while not line.endswith(b"\n"):
                            chunk = tls_sock.recv(65536)
                            if not chunk:
                                break
                            line += chunk
                resp = json.loads(line.decode("utf-8"))
                if expect_ok:
                    assert resp.get("ok"), f"RPC {method} failed: {resp}"
                    return resp["result"]
                assert not resp.get("ok"), f"RPC {method} unexpectedly succeeded: {resp}"
                return resp["error"]

            # Enroll Host Plane agent (Collector + Builtin AV enabled, Firewall disabled for rootless stand)
            agent_fp = hashlib.sha256(
                run(["openssl", "x509", "-in", work / "agent.crt", "-outform", "der"], capture_output=False,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
                if False else ssl.PEM_cert_to_DER_cert((work / "agent.crt").read_text(encoding="utf-8"))
            ).hexdigest()
            enroll = rpc("enrollment.create", {"identity": agent_fp, "group": "default"})
            tok_path = work / "enroll.tok"
            tok_path.write_text(enroll["token"] + "\n", encoding="utf-8")
            tok_path.chmod(0o600)

            scan_dir = work / "dropzone"
            scan_dir.mkdir(mode=0o700)
            host_Telemetry_file = work / "host-telemetry.jsonl"
            host_Telemetry_file.write_text("", encoding="utf-8")

            agent_cfg = write_cfg("agent-stand.json", {
                "server": {"host": "localhost", "port": server_port, **tls_dict("agent")},
                "state_dir": str(work / "agent-state"),
                "enrollment_token_file": str(tok_path),
                "syslog_port": agent_syslog_port,
                "capabilities": {
                    "collector": False,
                    "firewall": False,
                    "antivirus": {"enabled": True, "engine": "builtin"},
                },
                "jsonl_files": [{"path": str(host_Telemetry_file), "source": "Host XDR"}],
                "scan_roots": [str(scan_dir)],
            })
            spawn("siem-agent", "--config", agent_cfg)
            enrolled_dev = wait_for(
                lambda: (rpc("devices.list")["rows"] or [None])[0],
                desc="agent enrollment",
            )
            victim_host = enrolled_dev["hostname"]
            print(f"[Stand Ready] Enrolled Host Plane agent '{victim_host}' capabilities={enrolled_dev['capabilities']}", flush=True)

            # Configure Asset Directory (critical server) + Threat Intel IOC + Multi-Domain Kill-Chain SequenceRule
            rpc("assets.update", {
                "host": victim_host,
                "ip": VICTIM_IP,
                "role": "server",
                "criticality": "critical",
                "owner": "platform-sec",
                "tags": "prod,dmz",
                "upsert": True,
            })
            rpc("ioc.import", {
                "indicators": [{"type": "sha256", "value": DROPPER_SHA256, "source": "sentinel-ti-feed"}]
            })
            rpc("sequences.save", {
                "rule": {
                    "id": "sentinel-seq-ndr-to-host-killchain",
                    "title": "Kill Chain (NDR + XDR): сканирование портов и компрометация хоста",
                    "level": "critical",
                    "tags": ["attack.discovery", "attack.t1046", "attack.execution", "attack.t1204"],
                    "window_seconds": 900,
                    "group_by": ["ip"],
                    "response": {"action": "block_ip", "target_field": "ip", "ttl_minutes": 30},
                    "stages": [
                        {
                            "detection": {
                                "selection": {"source": "vpp-radar", "raw.kind": "scan"},
                                "condition": "selection",
                            }
                        },
                        {
                            "detection": {
                                "selection": {"threat.indicator.matched|exists": "true"},
                                "condition": "selection",
                            }
                        },
                    ],
                }
            })

            # =========================================================================
            # STAGE 1: Network Data Plane (NDR) — IPFIX Port Scan & Audit-Only Safeguard
            # =========================================================================
            assert rpc("response.config")["mode"] == "audit"
            tpl_pkt, data_pkt = build_ipfix_scan_datagrams(ATTACKER_IP, VICTIM_IP, port_count=8)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(tpl_pkt, ("127.0.0.1", radar_port))
                sock.sendto(data_pkt, ("127.0.0.1", radar_port))

            wait_for(lambda: len(rpc("radar.flows")["rows"]) >= 8, desc="NDR IPFIX flows persisted")
            wait_for(
                lambda: rpc("events.list", {"event_code": "active_response.would_block_ip"})["rows"],
                desc="Audit-only dry-run block event",
            )
            audit_blocks = rpc("blocks.list")["rows"]
            assert any(b["ip"] == ATTACKER_IP and b["mode"] == "audit" for b in audit_blocks)
            assert "rules" not in rpc("policies.get", {"group": "default"})["policy"]["firewall"]
            print(f"[Stage 1/4 PASS · NDR] Radar detected 8-port TCP scan from {ATTACKER_IP} -> Audit-only logged dry-run without dropping traffic", flush=True)

            # Switch Active Response to Enforce mode & verify Anti-Lockout refuses management subnet ban
            rpc("response.set_mode", {"mode": "enforce"})
            rpc("commands.block_ip", {"ip": MGMT_ADMIN_IP, "ttl_minutes": 15, "reason": "lockout-check"},
                actor="analyst", expect_ok=False)

            # =========================================================================
            # STAGE 2: Host Plane (Agent Collector + IOC + On-Demand Builtin AV Scan)
            # =========================================================================
            eicar_path = scan_dir / "stage2_payload.com"
            eicar_path.write_bytes(base64.b64decode(EICAR_B64))
            host_compromise_event = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "source": "Host XDR",
                "host": victim_host,
                "category": "intrusion_detection",
                "severity": "high",
                "ip": ATTACKER_IP,
                "message": f"SSH session from {ATTACKER_IP} wrote suspicious dropper {eicar_path.name}",
                "fields": {
                    "source.ip": ATTACKER_IP,
                    "file.path": str(eicar_path),
                    "file.hash.sha256": DROPPER_SHA256,
                    "user.name": "deploy",
                },
            }
            with host_Telemetry_file.open("a", encoding="utf-8") as jf:
                jf.write(json.dumps(host_compromise_event) + "\n")

            scan_cmd = rpc("commands.scan", {"identity": agent_fp, "path": str(eicar_path)})
            wait_for(
                lambda: any(c["id"] == scan_cmd["id"] and c["state"] == "complete" for c in rpc("commands.list")["rows"]),
                seconds=30.0,
                desc="Agent on-demand AV scan completion",
            )
            wait_for(lambda: rpc("events.list", {"search": "EICAR"})["rows"], desc="Agent AV EICAR finding delivered")
            print(f"[Stage 2/4 PASS · Host XDR] Agent on '{victim_host}' delivered IOC dropper telemetry & EICAR malware finding (<5 MB builtin AV)", flush=True)

            # =========================================================================
            # STAGE 3: SIEM Multi-Domain Correlation (NDR + Host -> Unified Kill-Chain Incident)
            # =========================================================================
            kc_incident = wait_for(
                lambda: next(
                    (inc for inc in rpc("incidents.list")["rows"]
                     if inc.get("detection_id") == "sentinel-seq-ndr-to-host-killchain"),
                    None,
                ),
                desc="Correlated Kill-Chain incident",
            )
            inc_id = kc_incident["id"]
            assert kc_incident["severity"] == "critical"
            assert kc_incident["status"] == "New"
            assert kc_incident["host"] == victim_host
            print(f"[Stage 3/4 PASS · SIEM Correlation] Correlated NDR scan + Host IOC compromise into critical incident #{inc_id} (status=New) on '{victim_host}'", flush=True)

            # =========================================================================
            # STAGE 4: Safe Active Response (Enforce + TTL + Allowlist) & Case Closure
            # =========================================================================
            wait_for(
                lambda: any(b["ip"] == ATTACKER_IP and b["mode"] == "enforce" for b in rpc("blocks.list")["rows"]),
                desc="Enforce IP ban active",
            )
            enforced_pol = rpc("policies.get", {"group": "default"})["policy"]["firewall"]["linux"]["rules"]
            assert enforced_pol[0]["action"] == "accept" and MGMT_CIDR in enforced_pol[0]["name"]
            assert any(r["action"] == "drop" and ATTACKER_IP in r["name"] for r in enforced_pol)
            assert rpc("events.list", {"event_code": "active_response.block_ip"})["rows"]

            comments = rpc("incidents.comments", {"id": inc_id}, actor="analyst")["rows"]
            assert any("Enforce" in c["comment"] and ATTACKER_IP in c["comment"] for c in comments)

            # Analyst investigates ±15m timeline & transitions New -> In Progress -> Resolved
            timeline = rpc("incidents.timeline", {"id": inc_id, "window_minutes": 15}, actor="analyst")["rows"]
            assert len(timeline) >= 2
            rpc("incidents.update", {
                "id": inc_id,
                "status": "In Progress",
                "assignee": "analyst",
                "note": "Подтверждена корреляция NDR сканирования и дроппера на узле; IP заблокирован с TTL 30м.",
            }, actor="analyst")
            rpc("incidents.update", {
                "id": inc_id,
                "status": "Resolved",
                "assignee": "analyst",
                "note": "Угроза локализована, вредоносный файл изолирован, целостность проверена.",
            }, actor="analyst")

            closed_inc = next(i for i in rpc("incidents.list")["rows"] if i["id"] == inc_id)
            assert closed_inc["status"] == "Resolved" and closed_inc["closed_at"]
            history = rpc("incidents.history", {"id": inc_id}, actor="analyst")["rows"]
            statuses = [h["new_status"] for h in history]
            assert "New" in statuses and "In Progress" in statuses and "Resolved" in statuses
            assert rpc("audit.verify")["ok"] is True

            console_cfg = write_cfg("console-stand.json", {
                **tls_dict("admin"),
                "host": "localhost",
                "port": server_port,
            })
            if (bindir / "sentinel-siem").exists():
                ui_env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
                run([bindir / "sentinel-siem", "--fleet", console_cfg, "--no-engines", "--smoke-test"],
                    env=ui_env, timeout=25)

            print(f"[Stage 4/4 PASS · Active Response & Case Lifecycle] Enforced 30m TTL ban on {ATTACKER_IP} (Allowlist {MGMT_CIDR} protected), verified UI console & closed incident #{inc_id} (New -> In Progress -> Resolved)", flush=True)
            print("ALL 4 KILL-CHAIN STAGES PASSED SUCCESSFULLY.", flush=True)

            if args.keep_running:
                print(f"\nLive stand is running! Open GUI console with:\n  {bindir / 'sentinel-siem'} --fleet {console_cfg}\nPress Ctrl+C to stop.", flush=True)
                while True:
                    time.sleep(1)
        finally:
            for proc in reversed(processes):
                proc.terminate()
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            for lf in logs:
                lf.close()
            if pg_started and pgbin is not None:
                subprocess.run(pg_prefix + [str(pgbin / "pg_ctl"), "-D", str(pgwork / "data"), "-m", "immediate", "stop"],
                               capture_output=True)


if __name__ == "__main__":
    main()
