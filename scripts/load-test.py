#!/usr/bin/env python3
"""Autonomous PostgreSQL + mTLS fleet + TCP syslog load benchmark for Sentinel SIEM."""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def run(args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, text=True, **kwargs)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(fn, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = fn()
        if res:
            return res
        time.sleep(0.1)
    raise TimeoutError("Timed out waiting for condition")


def read_rss_kib(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError:
        pass
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", default="build-lan")
    parser.add_argument("--devices", type=int, default=20)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--batch-size", type=int, default=50)
    args = parser.parse_args()

    build = (ROOT / args.build).resolve()
    processes = []
    with tempfile.TemporaryDirectory(prefix="sentinel-load-") as temp:
        work = Path(temp)
        work.chmod(0o755)
        prefix = []
        user = getpass.getuser()
        pgwork = work / "postgres"
        pgwork.mkdir()
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            import pwd
            acc = pwd.getpwnam("postgres")
            user = "postgres"
            prefix = ["runuser", "-u", user, "--"]
            os.chown(pgwork, acc.pw_uid, acc.pw_gid)

        pgbin = Path(run(["pg_config", "--bindir"]).stdout.strip())
        pgport = free_port()
        pgstarted = False
        try:
            run(prefix + [pgbin / "initdb", "-D", pgwork / "data", "--auth=trust", "--no-locale", "--encoding=UTF8"])
            run(prefix + [pgbin / "pg_ctl", "-D", pgwork / "data", "-l", pgwork / "pg.log",
                          "-o", f"-h 127.0.0.1 -p {pgport} -k {pgwork}", "-w", "start"])
            pgstarted = True
            run([pgbin / "createdb", "-h", "127.0.0.1", "-p", pgport, "-U", user, "sentinel_load"])

            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", work / "ca.key", "-out", work / "ca.crt",
                 "-subj", "/CN=LoadTest CA", "-days", "1",
                 "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                 "-addext", "subjectKeyIdentifier=hash",
                 "-addext", "authorityKeyIdentifier=keyid:always"])

            def issue_cert(name, server=False):
                run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                     "-keyout", work / f"{name}.key", "-out", work / f"{name}.csr", "-subj", f"/CN={name}"])
                ext = work / "ext.txt"
                ext.write_text(
                    "basicConstraints=critical,CA:FALSE\n"
                    "keyUsage=critical,digitalSignature,keyEncipherment\n"
                    "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
                    + ("extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
                       if server else "extendedKeyUsage=clientAuth\n")
                )
                run(["openssl", "x509", "-req", "-in", work / f"{name}.csr",
                     "-CA", work / "ca.crt", "-CAkey", work / "ca.key", "-CAcreateserial",
                     "-out", work / f"{name}.crt", "-days", "1", "-extfile", ext])
                der = ssl.PEM_cert_to_DER_cert((work / f"{name}.crt").read_text())
                return hashlib.sha256(der).hexdigest()

            issue_cert("server", server=True)
            issue_cert("admin")
            dev_fps = [issue_cert(f"dev-{i:03d}") for i in range(args.devices)]

            server_port = free_port()
            syslog_tcp = free_port()
            server_cfg = work / "server.json"
            server_cfg.write_text(json.dumps({
                "ca": str(work / "ca.crt"),
                "certificate": str(work / "server.crt"),
                "private_key": str(work / "server.key"),
                "listen": "127.0.0.1",
                "port": server_port,
                "syslog": {"enabled": True, "listen": "127.0.0.1", "udp_port": 0,
                           "tcp_port": syslog_tcp, "tls_port": 0,
                           "allowed_sources": ["127.0.0.1/32"], "rate_limit_eps": 50000},
                "database": {"host": "127.0.0.1", "port": pgport, "name": "sentinel_load", "user": user},
            }))
            run([build / "siem-server", "--config", server_cfg,
                 "--add-operator", work / "admin.crt", "--name", "admin", "--role", "admin"])

            ready = work / "ready"
            srv_log = open(work / "server.log", "w+")
            server = subprocess.Popen([str(build / "siem-server"), "--config", server_cfg, "--ready-file", ready],
                                      stdout=srv_log, stderr=srv_log)
            processes.append(server)
            wait_for(ready.exists)

            def rpc_call(ctx, method, params=None):
                with socket.create_connection(("127.0.0.1", server_port), timeout=10) as tcp:
                    with ctx.wrap_socket(tcp, server_hostname="localhost") as conn:
                        conn.sendall(json.dumps({"method": method, "params": params or {}}).encode() + b"\n")
                        buf = b""
                        while b"\n" not in buf:
                            chunk = conn.recv(65536)
                            if not chunk:
                                raise RuntimeError("Server closed connection")
                            buf += chunk
                        resp = json.loads(buf)
                        if not resp.get("ok"):
                            raise RuntimeError(resp.get("error", "RPC failed"))
                        return resp.get("result", {})

            def make_ctx(name):
                ctx = ssl.create_default_context(cafile=str(work / "ca.crt"))
                ctx.load_cert_chain(str(work / f"{name}.crt"), str(work / f"{name}.key"))
                return ctx

            admin_ctx = make_ctx("admin")
            dev_ctxs = [make_ctx(f"dev-{i:03d}") for i in range(args.devices)]
            for i, fp in enumerate(dev_fps):
                ticket = rpc_call(admin_ctx, "enrollment.create", {"identity": fp})
                rpc_call(dev_ctxs[i], "agent.enroll",
                         {"token": ticket["token"], "hostname": f"load-pc-{i:03d}", "platform": "linux"})

            sample_xml = (
                "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
                "<EventID>4625</EventID><Channel>Security</Channel></System>"
                "<EventData><Data Name='TargetUserName'>bob</Data>"
                "<Data Name='IpAddress'>192.0.2.55</Data></EventData></Event>"
            )

            def build_batch(idx):
                items = []
                for j in range(args.batch_size):
                    mod = j % 3
                    if mod == 0:
                        ev = {"source": "Windows Event Log", "category": "Security",
                              "severity": "info", "message": sample_xml}
                    elif mod == 1:
                        ev = {"source": "journald", "category": "system", "severity": "info",
                              "message": "Failed password for alice from 198.51.100.4 port 50000 ssh2"}
                    else:
                        ev = {"source": "Syslog", "category": "network", "severity": "info",
                              "message": f"Allowed connection #{j} on dev-{idx}"}
                    items.append({"id": str(uuid.uuid4()), "event": ev})
                return items

            stop_at = time.monotonic() + args.seconds
            lock = threading.Lock()
            latencies_ms = []
            errors = 0
            agent_events = 0
            syslog_msgs = 0

            def device_worker(idx):
                nonlocal errors, agent_events
                ctx = dev_ctxs[idx]
                local_lats = []
                local_evs = 0
                local_errs = 0
                while time.monotonic() < stop_at:
                    batch = build_batch(idx)
                    t0 = time.perf_counter()
                    try:
                        res = rpc_call(ctx, "agent.poll", {"events": batch, "health": {"queue_events": 0}})
                        local_lats.append((time.perf_counter() - t0) * 1000.0)
                        local_evs += len(res.get("ack", []))
                    except Exception:
                        local_errs += 1
                        time.sleep(0.05)
                with lock:
                    latencies_ms.extend(local_lats)
                    agent_events += local_evs
                    errors += local_errs

            def syslog_worker():
                nonlocal syslog_msgs, errors
                try:
                    with socket.create_connection(("127.0.0.1", syslog_tcp), timeout=5) as sock:
                        msg = b"<14>1 2026-12-03T12:00:00Z net-gw01 - - - - load-syslog-event\n"
                        while time.monotonic() < stop_at:
                            sock.sendall(msg * 20)
                            syslog_msgs += 20
                            time.sleep(0.02)
                except Exception:
                    with lock:
                        errors += 1

            t_start = time.monotonic()
            threads = [threading.Thread(target=device_worker, args=(i,)) for i in range(args.devices)]
            threads.append(threading.Thread(target=syslog_worker))
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            elapsed = time.monotonic() - t_start
            time.sleep(1.2)  # let final syslog flush

            rss_kib = read_rss_kib(server.pid)
            q_start = time.perf_counter()
            filtered = rpc_call(admin_ctx, "events.list", {"event_code": "4625", "limit": 100})
            query_ms = (time.perf_counter() - q_start) * 1000.0

            psql = [pgbin / "psql", "-X", "-h", "127.0.0.1", "-p", pgport, "-U", user,
                    "-d", "sentinel_load", "-Atc"]
            total_events = int(run([*psql, "SELECT COUNT(*) FROM events"]).stdout.strip())
            total_incidents = int(run([*psql, "SELECT COUNT(*) FROM incidents"]).stdout.strip())

            lat_sorted = sorted(latencies_ms)
            p50 = statistics.median(lat_sorted) if lat_sorted else 0.0
            p95 = lat_sorted[int(0.95 * (len(lat_sorted) - 1))] if lat_sorted else 0.0
            report = {
                "devices": args.devices,
                "duration_seconds": round(elapsed, 2),
                "batch_size": args.batch_size,
                "agent_events_acked": agent_events,
                "syslog_sent": syslog_msgs,
                "db_events_total": total_events,
                "db_incidents_total": total_incidents,
                "sustained_eps": round(total_events / elapsed, 1) if elapsed > 0 else 0.0,
                "poll_count": len(latencies_ms),
                "poll_p50_ms": round(p50, 2),
                "poll_p95_ms": round(p95, 2),
                "filtered_events_query_ms": round(query_ms, 2),
                "filtered_rows_returned": len(filtered.get("rows", [])),
                "errors": errors,
                "server_rss_mib": round(rss_kib / 1024.0, 1),
            }
            print(json.dumps(report, indent=2))
        finally:
            for p in processes:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(10)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
            if pgstarted:
                run(prefix + [pgbin / "pg_ctl", "-D", pgwork / "data", "-m", "immediate", "-w", "stop"])


if __name__ == "__main__":
    main()

