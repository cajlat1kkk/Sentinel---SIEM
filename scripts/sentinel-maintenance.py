#!/usr/bin/env python3
"""Local Sentinel maintenance. JSON results; no elevation or service reconfiguration."""
import argparse
from contextlib import contextmanager
import csv
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zipfile


def run(argv, timeout=30, env=None, discard=False):
    try:
        result = subprocess.run(list(map(str, argv)), stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL if discard else subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=timeout, env=env, text=True)
    except subprocess.TimeoutExpired:
        raise ValueError(f"{Path(argv[0]).name}: timeout ({timeout}s)") from None
    if result.returncode:
        # Never echo a connection string, password, child argv or arbitrary SQL here.
        raise ValueError(f"{Path(argv[0]).name}: failed (exit {result.returncode}); "
                         "check credentials, permissions, certificate validity and tool versions")
    return result.stdout or ""


def read_json(path):
    with open(path, encoding="utf-8") as source:
        result = json.load(source)
    if not isinstance(result, dict):
        raise ValueError("Configuration must be a JSON object")
    return result


@contextmanager
def new_output(path):
    """Reserve a new private directory; a failure never leaves a successful-looking result."""
    path = Path(path).absolute()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.mkdir(mode=0o700)  # Exclusive; refuse existing directories and symlinks.
    try:
        yield path
    except BaseException:
        shutil.rmtree(path)
        raise


def issue(args):
    if args.action == "issue-deployment" and not args.server_name.strip():
        raise ValueError("A stable server DNS name or IP is required")
    helper = Path(__file__).with_name("fleet-pki.py")
    with new_output(args.output) as output:
        ca = Path(args.ca_dir).resolve() if args.ca_dir else output / "ca"
        if args.action == "issue-identity" and not args.ca_dir:
            raise ValueError("An existing --ca-dir is required for an endpoint/operator")
        if not args.ca_dir:
            run([sys.executable, helper, "init-ca", "--ca-dir", ca], timeout=120)
        identities = [("server", "Sentinel server", args.server_name),
                      ("operator", "Sentinel administrator", None)] if args.action == "issue-deployment" else [
                          ("identity", args.name, None)]
        result = {"output": str(output), "ca_directory": str(ca), "identities": {}}
        for folder, name, host in identities:
            dest = output / folder
            command = [sys.executable, helper, "issue", "--ca-dir", ca,
                       "--output", dest, "--name", name]
            if host:
                command += ["--server-name", host]
            run(command, timeout=120)
            result["identities"][folder] = {
                "ca": str(dest / "ca.crt"), "certificate": str(dest / "identity.crt"),
                "private_key": str(dest / "identity.key")}
        return result


def issue_fleet(args):
    if not 1 <= args.ttl_hours <= 720:
        raise ValueError("ttl-hours must be 1..720")
    entries = []
    seen = set()
    def add_host(hostname, platform="linux", group="default"):
        hostname = hostname.strip()
        platform = platform.strip().lower() or "linux"
        group = group.strip() or "default"
        if not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", hostname):
            raise ValueError(f"Invalid hostname: {hostname}")
        if platform not in ("linux", "windows"):
            raise ValueError(f"Invalid platform for {hostname}: {platform}")
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", group):
            raise ValueError(f"Invalid group for {hostname}: {group}")
        if hostname in seen:
            raise ValueError(f"Duplicate hostname: {hostname}")
        seen.add(hostname)
        entries.append((hostname, platform, group))

    if args.hosts:
        with open(args.hosts, encoding="utf-8", newline="") as f:
            for row in csv.reader(f):
                if not row or row[0].strip().startswith("#"):
                    continue
                if row[0].strip().lower() == "hostname" and len(row) >= 2 and row[1].strip().lower() == "platform":
                    continue
                add_host(row[0], row[1] if len(row) > 1 else "linux", row[2] if len(row) > 2 else "default")
    for spec in args.hostname or []:
        parts = spec.split(":")
        if len(parts) > 3:
            raise ValueError(f"Invalid --hostname spec: {spec}")
        add_host(parts[0], parts[1] if len(parts) > 1 else "linux", parts[2] if len(parts) > 2 else "default")
    if not entries:
        raise ValueError("Provide --hosts CSV or at least one --hostname")

    console = read_json(args.console_config) if args.console_config else {}
    server_host = args.server_host or console.get("host", "")
    server_port = int(args.server_port or console.get("port", 7443))
    if not server_host:
        raise ValueError("Provide --server-host or --console-config with host")
    if not args.console_config:
        raise ValueError("--console-config is required to create enrollment tokens")

    helper = Path(__file__).with_name("fleet-pki.py")
    ca_dir = Path(args.ca_dir).resolve()
    issuer_dir = Path(args.issuer_dir).resolve() if args.issuer_dir else None

    with new_output(args.output) as output:
        bundles = []
        for hostname, platform, group in entries:
            hdir = output / hostname
            cmd = [sys.executable, helper, "issue", "--ca-dir", ca_dir, "--output", hdir, "--name", hostname]
            if issuer_dir:
                cmd += ["--issuer-dir", issuer_dir]
            run(cmd, timeout=120)
            leaf_pem = (hdir / "identity.crt").read_text().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
            fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(leaf_pem)).hexdigest()
            with tempfile.TemporaryDirectory(dir=output) as tmp:
                pfile = Path(tmp) / "params.json"
                ofile = Path(tmp) / "out.json"
                pfile.write_text(json.dumps({"identity": fp, "group": group, "ttl_hours": args.ttl_hours}))
                pfile.chmod(0o600)
                run([args.fleetctl, "--config", str(args.console_config), "enrollment.create",
                     "--params", str(pfile), "--output", str(ofile)], timeout=30)
                tok = read_json(ofile)["token"]
            tok_file = hdir / "enrollment.token"
            tok_file.write_text(tok + "\n")
            tok_file.chmod(0o600)
            agent_cfg = {
                "server": {
                    "host": server_host,
                    "port": server_port,
                    "ca": "ca.crt",
                    "certificate": "identity.crt",
                    "private_key": "identity.key",
                },
                "state_dir": "/var/lib/sentinel-agent" if platform == "linux" else "C:/ProgramData/Sentinel SIEM/agent-state",
                "enrollment_token_file": "enrollment.token",
                "manage_firewall": False,
                "collect_system": True,
                "syslog_port": 5514,
                "queue_max_events": 100000,
                "queue_max_mib": 256,
                "scan_roots": ["/home"] if platform == "linux" else ["C:/Users"],
            }
            cfg_file = hdir / "agent.json"
            cfg_file.write_text(json.dumps(agent_cfg, indent=2) + "\n")
            cfg_file.chmod(0o600)
            if platform == "linux":
                archive = output / f"{hostname}.tar.gz"
                with tarfile.open(archive, "w:gz") as tf:
                    for item in sorted(hdir.iterdir()):
                        tf.add(item, arcname=item.name)
            else:
                archive = output / f"{hostname}.zip"
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for item in sorted(hdir.iterdir()):
                        zf.write(item, arcname=item.name)
            archive.chmod(0o600)
            bundles.append({"hostname": hostname, "platform": platform, "group": group,
                            "fingerprint": fp, "directory": str(hdir), "archive": str(archive)})
        return {"output": str(output), "bundles": bundles}


@contextmanager
def database_environment(config):
    db = config.get("database")
    if not isinstance(db, dict):
        raise ValueError("Select server.json with a database object")
    host, port = str(db.get("host", "127.0.0.1")), str(int(db.get("port", 5432)))
    name, user = str(db.get("name", "sentinel")), str(db.get("user", "sentinel"))
    if not 1 <= int(port) <= 65535 or any(not v or any(c in v for c in "\r\n\0*") for v in (host, name, user)):
        raise ValueError("Invalid PostgreSQL connection fields")
    if "=" in name or name.startswith(("postgres://", "postgresql://")):
        raise ValueError("Database name must not be a connection string")
    mode = db.get("sslmode", "prefer" if host in ("127.0.0.1", "localhost", "::1") else "verify-full")
    if mode not in ("disable", "prefer", "require", "verify-ca", "verify-full"):
        raise ValueError("Invalid PostgreSQL sslmode")
    password = os.environ.get("SIEM_DB_PASSWORD", "")
    if "password_file" in db:
        with open(db["password_file"], encoding="utf-8") as source:
            password = source.read(4097).strip()
        if len(password) > 4096:
            raise ValueError("Password file is too large")
    if any(c in password for c in "\r\n\0"):
        raise ValueError("Password contains an unsupported line break")
    # A fresh PG environment prevents inherited PGSERVICE/PGOPTIONS/PGPASSWORD changing the target.
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG") and k != "SIEM_DB_PASSWORD"}
    with tempfile.TemporaryDirectory(prefix="sentinel-pgpass-") as directory:
        passfile = Path(directory) / "pgpass"
        escape = lambda value: value.replace("\\", "\\\\").replace(":", "\\:")
        passfile.write_text(":".join(map(escape, (host, port, name, user, password))) + "\n")
        passfile.chmod(0o600)
        env.update(PGHOST=host, PGPORT=port, PGDATABASE=name, PGUSER=user,
                   PGPASSFILE=str(passfile), PGCONNECT_TIMEOUT="10", PGSSLMODE=mode)
        if db.get("sslrootcert"):
            env["PGSSLROOTCERT"] = str(db["sslrootcert"])
        yield env


def digest(path):
    with open(path, "rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def backup(args):
    config = read_json(args.config)
    root = Path(args.output).absolute()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    with new_output(root / ("backup-" + name)) as destination:
        archive = destination / "database.dump"
        with database_environment(config) as env:
            run(["pg_dump", "--no-password", "--format=custom", "--file", archive], args.timeout, env)
        # Read all compressed data, not just the TOC; no SQL is executed.
        run(["pg_restore", "--file", os.devnull, archive], args.timeout, discard=True)
        manifest = {"format": "sentinel-postgresql-backup-v1", "created_utc": datetime.now(timezone.utc).isoformat(),
                    "archive": "database.dump", "bytes": archive.stat().st_size,
                    "sha256": digest(archive), "validation": "full archive read; restore rehearsal required",
                    "database": config["database"].get("name", "sentinel"),
                    "pg_dump_version": run(["pg_dump", "--version"]).strip()}
        (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        pruned = 0
        keep = int(getattr(args, "keep", 0) or 0)
        if keep > 0:
            existing = []
            for entry in root.iterdir():
                if entry.is_dir() and entry.name.startswith("backup-") and (entry / "manifest.json").is_file():
                    try:
                        m = read_json(entry / "manifest.json")
                        if m.get("format") == "sentinel-postgresql-backup-v1":
                            existing.append((str(m.get("created_utc", "")), entry.name, entry))
                    except (OSError, ValueError):
                        pass
            existing.sort(key=lambda item: (item[0], item[1]), reverse=True)
            for _, _, old_dir in existing[keep:]:
                shutil.rmtree(old_dir)
                pruned += 1
        return {"backup_directory": str(destination), "pruned": pruned, **manifest}


def verify_backup(args):
    directory = Path(args.output)
    manifest = read_json(directory / "manifest.json")
    archive = directory / "database.dump"
    if manifest.get("format") != "sentinel-postgresql-backup-v1" or manifest.get("archive") != archive.name:
        raise ValueError("Unsupported backup manifest")
    if archive.stat().st_size != manifest["bytes"] or digest(archive) != manifest["sha256"]:
        raise ValueError("Backup size or SHA-256 mismatch")
    run(["pg_restore", "--file", os.devnull, archive], args.timeout, discard=True)
    return {"validation": "SHA-256 and full archive read passed; restore rehearsal required"}


def network_probe(args):
    config = read_json(args.config)
    agent = isinstance(config.get("server"), dict)
    identity = config["server"] if agent else config
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(identity["ca"])
    context.load_cert_chain(identity["certificate"], identity["private_key"], password="")
    with socket.create_connection((identity["host"], int(identity["port"])), timeout=8) as tcp:
        with context.wrap_socket(tcp, server_hostname=identity["host"]) as tls:
            # A read-only RPC forces TLS 1.3 client-auth alerts to be received, too.
            tls.sendall(b'{"method":"session","params":{}}\n')
            data = bytearray()
            while b"\n" not in data:
                chunk = tls.recv(4096)
                if not chunk or len(data) + len(chunk) > 1048576:
                    raise ValueError("Invalid or missing Fleet response")
                data.extend(chunk)
            response = json.loads(data)
            if agent and response.get("ok") is False and response.get("error") == "Operator access denied":
                return {"detail": "mTLS and Fleet response OK; agent enrollment/delivery not tested"}
            if not agent and response.get("ok") is True and response.get("result", {}).get("role") in ("admin", "analyst", "auditor"):
                return {"detail": "mTLS and operator session OK"}
            raise ValueError("Fleet identity has no expected access; check registration/revocation and certificate role")


def diagnose(args):
    config = read_json(args.config)
    server = "database" in config
    agent = isinstance(config.get("server"), dict)
    identity = config["server"] if agent else config
    checks = []

    def check(name, action, hint):
        try:
            detail = action()
            checks.append({"check": name, "status": "ok", "detail": detail or "OK"})
        except (OSError, ValueError, KeyError, ssl.SSLError) as error:
            checks.append({"check": name, "status": "error", "detail": str(error), "hint": hint})

    def certificates():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(identity["ca"])
        ctx.load_cert_chain(identity["certificate"], identity["private_key"], password="")
        run(["openssl", "verify", "-x509_strict", "-purpose", "sslserver" if server else "sslclient",
             "-CAfile", identity["ca"], identity["certificate"]])
        return run(["openssl", "x509", "-in", identity["certificate"], "-noout", "-dates"]).strip()

    check("certificate-and-key", certificates, "Check CA, validity dates, certificate purpose and matching private key.")
    try:
        run(["openssl", "x509", "-in", identity["certificate"], "-checkend", "2592000", "-noout"])
    except (OSError, ValueError, KeyError):
        checks.append({"check": "certificate-expiry", "status": "warning", "detail": "Certificate expires within 30 days or cannot be read."})
    if server:
        def database():
            with database_environment(config) as env:
                return run(["psql", "-X", "--no-password", "-v", "ON_ERROR_STOP=1", "-Atc", "SELECT 1"], 15, env).strip()
        check("postgresql", database, "Check PostgreSQL service, pg_hba.conf, password file, TLS and client tools.")
        checks.append({"check": "remote-connectivity", "status": "info", "detail": "Run diagnose with console.json from another LAN PC to verify reachability and operator access."})
    else:
        def connection():
            try:
                result = subprocess.run([sys.executable, __file__, "_probe", "--config", str(args.config)],
                                        capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=15)
            except subprocess.TimeoutExpired:
                raise ValueError("DNS/TCP/TLS/RPC timeout (15s)") from None
            response = json.loads(result.stdout)
            if result.returncode or not response.get("ok"):
                raise ValueError(response.get("error", "Connection probe failed"))
            return response["detail"]
        check("fleet-connection", connection,
              "Check server DNS/IP, port, SAN, trusted CA, service/firewall and operator registration.")
    if args.service:
        check("service", lambda: run(["systemctl", "is-active", args.service], 10).strip(),
              "Inspect systemctl status and journalctl for this service.")
    return {"ok": not any(c["status"] == "error" for c in checks), "checks": checks}


def archive_events(args):
    config_path = getattr(args, "config", None)
    db_path = getattr(args, "db", None)
    if bool(config_path) == bool(db_path):
        raise ValueError("Specify either --config or --db")
    older_days = int(getattr(args, "older_than_days", 90))
    if older_days < 0 or older_days > 36500:
        raise ValueError("older-than-days must be between 0 and 36500")
    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=older_days)
    cutoff_iso = cutoff_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    signing_key = getattr(args, "signing_key", None)
    if signing_key and not Path(signing_key).is_file():
        raise ValueError("Signing key file not found")

    cols = ("id", "time", "source", "host", "ip", "severity", "message", "raw",
            "fields", "event_code", "user_name", "process_name", "source_ip", "destination_ip")
    records = []
    archived_ids = []
    if db_path:
        db_file = Path(db_path)
        if not db_file.is_file():
            raise ValueError("SQLite database file not found")
        conn = sqlite3.connect(str(db_file))
        try:
            sql = (f"SELECT {','.join(cols)} FROM events WHERE time < ? "
                   "AND id NOT IN (SELECT event_id FROM incidents WHERE event_id IS NOT NULL "
                   "AND status IN ('open', 'investigating', 'New', 'In Progress')) ORDER BY id")
            for row in conn.execute(sql, (cutoff_iso,)):
                rec = dict(zip(cols, row))
                archived_ids.append(int(rec["id"]))
                records.append(rec)
        finally:
            conn.close()
    else:
        config = read_json(config_path)
        with database_environment(config) as env:
            sql = ("SELECT row_to_json(t)::text FROM ("
                   f"SELECT {','.join(cols)} FROM events WHERE time < :'cutoff' "
                   "AND id NOT IN (SELECT event_id FROM incidents WHERE event_id IS NOT NULL "
                   "AND status IN ('open', 'investigating', 'New', 'In Progress')) ORDER BY id) t")
            raw_out = run(["psql", "-X", "--no-password", "-v", "ON_ERROR_STOP=1",
                           "-v", f"cutoff={cutoff_iso}", "-Atc", sql], args.timeout, env)
        for line in raw_out.splitlines():
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            archived_ids.append(int(rec["id"]))
            records.append(rec)

    root = Path(args.output).absolute()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    with new_output(root / ("cold-" + name)) as destination:
        archive = destination / "events.jsonl.gz"
        with gzip.open(archive, "wt", encoding="utf-8", compresslevel=6) as gz:
            for rec in records:
                gz.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
        archive.chmod(0o600)
        manifest = {
            "format": "sentinel-cold-archive-v1",
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "cutoff_utc": cutoff_iso,
            "older_than_days": older_days,
            "count": len(records),
            "archive": archive.name,
            "bytes": archive.stat().st_size,
            "sha256": digest(archive),
        }
        if signing_key:
            sig = destination / "events.jsonl.gz.sig"
            run(["openssl", "dgst", "-sha256", "-sign", str(signing_key), "-out", str(sig), str(archive)], 30)
            sig.chmod(0o600)
            manifest["signature"] = sig.name
            manifest["signature_algorithm"] = "rsa-sha256"
        manifest_path = destination / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        manifest_path.chmod(0o600)

        deleted = 0
        if getattr(args, "delete_archived", False) and archived_ids:
            if db_path:
                conn = sqlite3.connect(str(db_path))
                try:
                    with conn:
                        for i in range(0, len(archived_ids), 400):
                            chunk = archived_ids[i:i + 400]
                            placeholders = ",".join("?" for _ in chunk)
                            cur = conn.execute(f"DELETE FROM events WHERE id IN ({placeholders})", chunk)
                            deleted += cur.rowcount if cur.rowcount and cur.rowcount > 0 else len(chunk)
                finally:
                    conn.close()
            else:
                config = read_json(config_path)
                max_id = max(archived_ids)
                with database_environment(config) as env:
                    del_sql = ("DELETE FROM events WHERE time < :'cutoff' AND id <= :max_id "
                               "AND id NOT IN (SELECT event_id FROM incidents WHERE event_id IS NOT NULL "
                               "AND status IN ('open', 'investigating', 'New', 'In Progress'))")
                    run(["psql", "-X", "--no-password", "-v", "ON_ERROR_STOP=1",
                         "-v", f"cutoff={cutoff_iso}", "-v", f"max_id={max_id}", "-c", del_sql],
                        args.timeout, env)
                deleted = len(archived_ids)
        return {"archive_directory": str(destination), "deleted": deleted, **manifest}


def verify_archive(args):
    directory = Path(args.output)
    manifest = read_json(directory / "manifest.json")
    archive = directory / "events.jsonl.gz"
    if manifest.get("format") != "sentinel-cold-archive-v1" or manifest.get("archive") != archive.name:
        raise ValueError("Unsupported cold archive manifest")
    if not archive.is_file():
        raise ValueError("Cold archive payload missing")
    if archive.stat().st_size != manifest.get("bytes") or digest(archive) != manifest.get("sha256"):
        raise ValueError("Cold archive size or SHA-256 mismatch")
    actual_count = 0
    with gzip.open(archive, "rt", encoding="utf-8") as gz:
        for line in gz:
            line = line.strip()
            if not line:
                continue
            json.loads(line)
            actual_count += 1
    if actual_count != int(manifest.get("count", -1)):
        raise ValueError(f"Record count mismatch: expected {manifest.get('count')}, got {actual_count}")
    sig_name = manifest.get("signature")
    pubkey = getattr(args, "public_key", None)
    sig_verified = False
    if sig_name:
        sig_path = directory / str(sig_name)
        if not sig_path.is_file():
            raise ValueError("Detached signature file missing")
        if pubkey:
            run(["openssl", "dgst", "-sha256", "-verify", str(pubkey),
                 "-signature", str(sig_path), str(archive)], 30)
            sig_verified = True
    elif pubkey:
        raise ValueError("Archive is unsigned, cannot verify with --public-key")
    return {"count": actual_count, "signature_verified": sig_verified,
            "validation": "SHA-256 and compressed JSONL integrity verified"}


def ensure_partitions(args):
    months_ahead = int(getattr(args, "months_ahead", 3))
    if not 1 <= months_ahead <= 24:
        raise ValueError("months-ahead must be 1..24")
    now = datetime.now(timezone.utc)
    year, month = now.year, now.month
    statements = [
        ("CREATE TABLE IF NOT EXISTS events_archive_partitioned ("
         "id BIGINT NOT NULL, time TEXT NOT NULL, source TEXT NOT NULL, host TEXT NOT NULL, "
         "ip TEXT NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL, raw TEXT NOT NULL, "
         "fields TEXT NOT NULL DEFAULT '{}', event_code TEXT NOT NULL DEFAULT '', "
         "user_name TEXT NOT NULL DEFAULT '', process_name TEXT NOT NULL DEFAULT '', "
         "source_ip TEXT NOT NULL DEFAULT '', destination_ip TEXT NOT NULL DEFAULT '') "
         "PARTITION BY RANGE (time);")
    ]
    partitions = []
    for offset in range(0, months_ahead + 1):
        m = month - 1 + offset
        y = year + m // 12
        mon = (m % 12) + 1
        next_m = month - 1 + offset + 1
        ny = year + next_m // 12
        nmon = (next_m % 12) + 1
        pname = f"events_archive_y{y:04d}m{mon:02d}"
        start_iso = f"{y:04d}-{mon:02d}-01T00:00:00Z"
        end_iso = f"{ny:04d}-{nmon:02d}-01T00:00:00Z"
        statements.append(
            f"CREATE TABLE IF NOT EXISTS {pname} PARTITION OF events_archive_partitioned "
            f"FOR VALUES FROM ('{start_iso}') TO ('{end_iso}');"
        )
        partitions.append(pname)
    if getattr(args, "dry_run", False):
        return {"applied": False, "partitions": partitions, "statements": statements}
    config = read_json(args.config)
    with database_environment(config) as env:
        for stmt in statements:
            run(["psql", "-X", "--no-password", "-v", "ON_ERROR_STOP=1", "-c", stmt], args.timeout, env)
    return {"applied": True, "partitions": partitions}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("issue-deployment", "issue-identity"):
        command = commands.add_parser(action)
        command.add_argument("--output", required=True, help="New private directory; must not exist")
        command.add_argument("--ca-dir", help="Existing CA; omit to create a CA for a new deployment")
        if action == "issue-deployment":
            command.add_argument("--server-name", required=True, help="Stable LAN DNS name or IP (SAN)")
        else:
            command.add_argument("--name", required=True)
    fleet_cmd = commands.add_parser("issue-fleet")
    fleet_cmd.add_argument("--ca-dir", required=True)
    fleet_cmd.add_argument("--issuer-dir")
    fleet_cmd.add_argument("--console-config", required=True)
    fleet_cmd.add_argument("--server-host")
    fleet_cmd.add_argument("--server-port", type=int)
    fleet_cmd.add_argument("--hosts", help="CSV file: hostname,platform[,group]")
    fleet_cmd.add_argument("--hostname", action="append", help="Host spec: name[:platform[:group]]")
    fleet_cmd.add_argument("--ttl-hours", type=int, default=168)
    fleet_cmd.add_argument("--fleetctl", default="siem-fleetctl")
    fleet_cmd.add_argument("--output", required=True)
    for action in ("backup", "verify-backup"):
        command = commands.add_parser(action)
        command.add_argument("--output", required=True, help="Backup root, or existing backup directory for verify-backup")
        command.add_argument("--timeout", type=int, default=3600)
        if action == "backup":
            command.add_argument("--config", required=True)
            command.add_argument("--keep", type=int, default=0, help="Keep N newest verified backups and prune older ones")
    arch_cmd = commands.add_parser("archive-events")
    arch_cmd.add_argument("--output", required=True, help="Parent directory for cold-<timestamp> archive")
    arch_cmd.add_argument("--config", help="Server configuration JSON (PostgreSQL)")
    arch_cmd.add_argument("--db", help="SQLite database path")
    arch_cmd.add_argument("--older-than-days", type=int, default=90)
    arch_cmd.add_argument("--signing-key", help="Optional RSA private key PEM for detached RSA-SHA256 signature")
    arch_cmd.add_argument("--delete-archived", action="store_true")
    arch_cmd.add_argument("--timeout", type=int, default=3600)
    varch_cmd = commands.add_parser("verify-archive")
    varch_cmd.add_argument("--output", required=True, help="Existing cold-<timestamp> archive directory")
    varch_cmd.add_argument("--public-key", help="RSA public key PEM for verifying events.jsonl.gz.sig")
    part_cmd = commands.add_parser("ensure-partitions")
    part_cmd.add_argument("--config")
    part_cmd.add_argument("--months-ahead", type=int, default=3)
    part_cmd.add_argument("--dry-run", action="store_true")
    part_cmd.add_argument("--timeout", type=int, default=120)
    for action in ("diagnose", "_probe"):
        command = commands.add_parser(action)
        command.add_argument("--config", required=True)
        command.add_argument("--service", choices=("sentinel-server.service", "sentinel-agent.service"))
    args = parser.parse_args()
    try:
        if hasattr(args, "output") and not args.output.strip():
            raise ValueError("Output directory is required")
        if hasattr(args, "timeout") and args.timeout <= 0:
            raise ValueError("Timeout must be positive")
        if hasattr(args, "keep") and args.keep < 0:
            raise ValueError("Keep count must be non-negative")
        action = {"issue-deployment": issue, "issue-identity": issue, "issue-fleet": issue_fleet,
                  "backup": backup, "verify-backup": verify_backup,
                  "archive-events": archive_events, "verify-archive": verify_archive,
                  "ensure-partitions": ensure_partitions,
                  "diagnose": diagnose, "_probe": network_probe}[args.action]
        result = {"ok": True, **action(args)}
    except (OSError, ValueError, KeyError, TypeError) as error:
        result = {"ok": False, "error": str(error)}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
