"""Security/error-path checks; real PKI, no host service or database changes."""
import argparse
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/sentinel-maintenance.py"
spec = importlib.util.spec_from_file_location("maintenance", SCRIPT)
maintenance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(maintenance)


class MaintenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="sentinel-maintenance-test-")
        cls.root = Path(cls.temporary.name)
        cls.bundle = cls.cli("issue-deployment", "--server-name", "127.0.0.1", "--output", cls.root / "pki")

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    @staticmethod
    def cli(*args, success=True):
        result = subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, text=True, timeout=120)
        value = json.loads(result.stdout)
        if bool(result.returncode == 0) != success or value["ok"] != success:
            raise AssertionError((result.returncode, value, result.stderr))
        return value

    def test_issued_bundle_and_individual_identity(self):
        identities = self.bundle["identities"]
        server, operator = identities["server"], identities["operator"]
        self.assertNotEqual(Path(server["private_key"]).read_bytes(), Path(operator["private_key"]).read_bytes())
        maintenance.run(["openssl", "verify", "-x509_strict", "-purpose", "sslserver", "-verify_ip", "127.0.0.1",
                         "-CAfile", server["ca"], server["certificate"]])
        issued = self.cli("issue-identity", "--ca-dir", self.root / "pki/ca", "--output", self.root / "endpoint", "--name", "PC-02")
        identity = issued["identities"]["identity"]
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_cert_chain(identity["certificate"], identity["private_key"])
        self.assertFalse((self.root / "endpoint/identity/ca.key").exists())
        if os.name != "nt":
            self.assertEqual((self.root / "pki").stat().st_mode & 0o777, 0o700)
            self.assertEqual(Path(identity["private_key"]).stat().st_mode & 0o777, 0o600)

    def test_refuse_overwrite_and_remove_partial_output(self):
        before = (self.root / "pki/ca/ca.key").read_bytes()
        self.cli("issue-deployment", "--server-name", "127.0.0.1", "--output", self.root / "pki", success=False)
        self.assertEqual(before, (self.root / "pki/ca/ca.key").read_bytes())
        self.cli("issue-deployment", "--server-name", "invalid/name", "--ca-dir", self.root / "pki/ca",
                 "--output", self.root / "failed", success=False)
        self.assertFalse((self.root / "failed").exists())

    def test_private_pgpass_and_environment_isolation(self):
        password = self.root / "password"
        password.write_text("test:back\\slash")
        config = {"database": {"password_file": str(password)}}
        with patch.dict(os.environ, {"PGSERVICE": "wrong", "PGPASSWORD": "secret", "PGOPTIONS": "-c x=y"}):
            with maintenance.database_environment(config) as env:
                self.assertNotIn("PGPASSWORD", env)
                self.assertNotIn("PGSERVICE", env)
                self.assertNotIn("PGOPTIONS", env)
                path = Path(env["PGPASSFILE"])
                self.assertEqual(path.read_text(), "127.0.0.1:5432:sentinel:sentinel:test\\:back\\\\slash\n")
                if os.name != "nt":
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertFalse(path.exists())
        with self.assertRaises(ValueError):
            with maintenance.database_environment({"database": {"name": "host=other password=secret"}}):
                pass

    def test_backup_failure_cleans_incomplete_archive(self):
        config = self.root / "server.json"
        config.write_text('{"database": {}}')
        def failed_dump(argv, *args, **kwargs):
            Path(argv[-1]).write_bytes(b"incomplete")
            raise ValueError("disk full")
        with patch.object(maintenance, "run", side_effect=failed_dump):
            with self.assertRaises(ValueError):
                maintenance.backup(argparse.Namespace(config=config, output=self.root / "backups", timeout=10))
        self.assertEqual(list((self.root / "backups").iterdir()), [])

    def test_diagnostic_reports_key_mismatch_and_refused_connection(self):
        server = self.bundle["identities"]["server"]
        operator = self.bundle["identities"]["operator"]
        config = self.root / "broken.json"
        config.write_text(json.dumps({**operator, "private_key": server["private_key"], "host": "127.0.0.1", "port": 1}))
        result = self.cli("diagnose", "--config", config, success=False)
        self.assertTrue(any(c["check"] == "certificate-and-key" and c["status"] == "error" for c in result["checks"]))
        config.write_text(json.dumps({**operator, "host": "127.0.0.1", "port": 1}))
        result = self.cli("diagnose", "--config", config, success=False)
        self.assertTrue(any(c["check"] == "fleet-connection" and c["status"] == "error" for c in result["checks"]))

    def test_intermediate_ca_and_issue_fleet(self):
        pki_script = Path(__file__).resolve().parents[1] / "scripts/fleet-pki.py"
        root_ca = self.root / "root-ca"
        inter_ca = self.root / "inter-ca"
        subprocess.run([sys.executable, str(pki_script), "init-ca", "--ca-dir", str(root_ca)],
                       check=True, capture_output=True)
        subprocess.run([sys.executable, str(pki_script), "init-intermediate",
                        "--ca-dir", str(root_ca), "--output", str(inter_ca)],
                       check=True, capture_output=True)
        # Explicit pathlen:0 root CA must reject init-intermediate.
        old_ca = self.root / "pathlen0-ca"
        old_ca.mkdir()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(old_ca / "ca.key"), "-out", str(old_ca / "ca.crt"),
                        "-subj", "/CN=OldPathlen0", "-days", "1",
                        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
                       check=True, capture_output=True)
        r_old = subprocess.run([sys.executable, str(pki_script), "init-intermediate",
                                "--ca-dir", str(old_ca), "--output", str(self.root / "bad-int")],
                               capture_output=True, text=True)
        self.assertNotEqual(r_old.returncode, 0)
        self.assertIn("pathlen:0", r_old.stderr + r_old.stdout)

        mock_ctl = self.root / "mock-fleetctl.py"
        mock_ctl.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "args = sys.argv[1:]\n"
            "params = json.loads(open(args[args.index('--params')+1]).read())\n"
            "assert params['ttl_hours'] == 72\n"
            "open(args[args.index('--output')+1], 'w').write(json.dumps({'token': 'a'*64}))\n"
        )
        mock_ctl.chmod(0o700)
        console_cfg = self.root / "fleet-console.json"
        console_cfg.write_text(json.dumps({"host": "siem.corp.local", "port": 7443}))
        hosts_csv = self.root / "hosts.csv"
        hosts_csv.write_text("hostname,platform,group\nlnx-01,linux,servers\nwin-01,windows,workstations\n")

        res = self.cli("issue-fleet", "--ca-dir", str(root_ca), "--issuer-dir", str(inter_ca),
                       "--console-config", str(console_cfg), "--hosts", str(hosts_csv),
                       "--ttl-hours", "72", "--fleetctl", str(mock_ctl),
                       "--output", str(self.root / "fleet-bundles"))
        self.assertEqual(len(res["bundles"]), 2)
        self.assertTrue((self.root / "fleet-bundles/lnx-01.tar.gz").is_file())
        self.assertTrue((self.root / "fleet-bundles/win-01.zip").is_file())
        lnx_cfg = json.loads((self.root / "fleet-bundles/lnx-01/agent.json").read_text())
        self.assertEqual(lnx_cfg["server"]["host"], "siem.corp.local")
        self.assertEqual(lnx_cfg["server"]["ca"], "ca.crt")
        cert_text = (self.root / "fleet-bundles/lnx-01/identity.crt").read_text()
        self.assertEqual(cert_text.count("BEGIN CERTIFICATE"), 2)

    def test_apply_agent_update_success_and_rollback(self):
        apply_script = Path(__file__).resolve().parents[1] / "scripts/apply-agent-update.py"
        state_dir = self.root / "upd-state"
        upd_dir = state_dir / "update"
        upd_dir.mkdir(parents=True)
        mock_bin = self.root / "upd-mock-bin"
        mock_bin.mkdir()
        log_file = self.root / "upd-actions.log"

        verify_bin = mock_bin / "siem-update-verify"
        verify_bin.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
        verify_bin.chmod(0o755)
        dpkg_bin = mock_bin / "dpkg"
        dpkg_bin.write_text(
            f"#!/usr/bin/env python3\nimport sys\nwith open({str(log_file)!r}, 'a') as f: f.write('dpkg:' + ' '.join(sys.argv[1:]) + '\\n')\n"
        )
        dpkg_bin.chmod(0o755)
        systemctl_bin = mock_bin / "systemctl"
        systemctl_bin.write_text(
            "#!/usr/bin/env python3\nimport os, pathlib, sys\n"
            f"with open({str(log_file)!r}, 'a') as f: f.write('systemctl:' + ' '.join(sys.argv[1:]) + '\\n')\n"
            "if os.environ.get('CREATE_HEALTHY') == '1':\n"
            f"    pathlib.Path({str(upd_dir / 'healthy')!r}).write_text('ok')\n"
        )
        systemctl_bin.chmod(0o755)

        pub = self.root / "upd.pub"
        pub.write_text("dummy")
        pkg1 = upd_dir / "agent_0.4.0.deb"
        pkg1.write_bytes(b"deb1")
        (upd_dir / "ready.json").write_text(json.dumps({
            "package": str(pkg1), "manifest": str(pkg1), "signature": str(pkg1), "sequence": 1
        }))
        env = dict(os.environ, PATH=f"{mock_bin}:{os.environ['PATH']}", CREATE_HEALTHY="1")
        res1 = subprocess.run([sys.executable, str(apply_script), "--state-dir", str(state_dir),
                               "--public-key", str(pub), "--verify-bin", str(verify_bin), "--wait-seconds", "2"],
                              env=env, capture_output=True, text=True)
        self.assertEqual(res1.returncode, 0, res1.stderr)
        r1 = json.loads((upd_dir / "result.json").read_text())
        self.assertTrue(r1["ok"] and not r1["rolled_back"])
        self.assertTrue((upd_dir / "rollback/agent_0.4.0.deb").is_file())

        # Second update fails health check and rolls back to agent_0.4.0.deb
        pkg2 = upd_dir / "agent_0.4.1.deb"
        pkg2.write_bytes(b"deb2")
        (upd_dir / "ready.json").write_text(json.dumps({
            "package": str(pkg2), "manifest": str(pkg2), "signature": str(pkg2), "sequence": 2
        }))
        env["CREATE_HEALTHY"] = "0"
        res2 = subprocess.run([sys.executable, str(apply_script), "--state-dir", str(state_dir),
                               "--public-key", str(pub), "--verify-bin", str(verify_bin), "--wait-seconds", "1"],
                              env=env, capture_output=True, text=True)
        self.assertNotEqual(res2.returncode, 0)
        r2 = json.loads((upd_dir / "result.json").read_text())
        self.assertFalse(r2["ok"])
        self.assertTrue(r2["rolled_back"])
        self.assertIn("rollback/agent_0.4.0.deb", log_file.read_text())

    def test_backup_keep_pruning(self):
        config = self.root / "server-keep.json"
        config.write_text('{"database": {"name": "sentinel"}}')
        backups = self.root / "backups-keep"
        counter = [0]

        def fake_run(argv, *args, **kwargs):
            if argv == ["pg_dump", "--version"]:
                return "pg_dump (PostgreSQL) 16"
            if argv[0] == "pg_dump":
                counter[0] += 1
                idx = argv.index("--file")
                Path(argv[idx + 1]).write_bytes(f"dump-{counter[0]}".encode())
                return ""
            if argv[0] == "pg_restore":
                return ""
            return ""

        with patch.object(maintenance, "run", side_effect=fake_run):
            for _ in range(3):
                res = maintenance.backup(argparse.Namespace(config=config, output=backups, timeout=10, keep=2))
        dirs = [p for p in backups.iterdir() if p.is_dir() and p.name.startswith("backup-")]
        self.assertEqual(len(dirs), 2)
        self.assertEqual(res["pruned"], 1)

    def test_cold_archive_partition_and_scheduled_report(self):
        db_file = self.root / "cold.sqlite"
        conn = sqlite3.connect(str(db_file))
        old_time = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        fresh_time = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        conn.executescript(
            """
            CREATE TABLE events(id INTEGER PRIMARY KEY, time TEXT, source TEXT, host TEXT, ip TEXT, severity TEXT,
                message TEXT, raw TEXT, fields TEXT, event_code TEXT, user_name TEXT, process_name TEXT,
                source_ip TEXT, destination_ip TEXT);
            CREATE TABLE incidents(id INTEGER PRIMARY KEY, event_id INTEGER, status TEXT, severity TEXT, sla_due TEXT);
            CREATE TABLE fleet_devices(identity TEXT, revoked INTEGER);
            CREATE TABLE endpoint_isolation(identity TEXT, isolated INTEGER);
            CREATE TABLE blocked_ips(ip TEXT);
            """
        )
        for idx, (tm, host, msg) in enumerate([(old_time, "h1", "old-1"), (old_time, "h2", "old-incident"), (fresh_time, "h3", "new-1")], start=1):
            conn.execute(
                "INSERT INTO events VALUES(?,?, 'Syslog', ?, '10.0.0.1', 'high', ?, '{}', '{}', '', '', '', '10.0.0.1', '')",
                (idx, tm, host, msg),
            )
        conn.execute("INSERT INTO incidents VALUES(1, 2, 'open', 'high', ?)", (old_time,))
        conn.commit()
        conn.close()

        priv = self.root / "archive.key"
        pub = self.root / "archive.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv)], check=True)
        subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True)

        arch_root = self.root / "archives"
        res = maintenance.archive_events(argparse.Namespace(
            output=arch_root, config=None, db=str(db_file), older_than_days=90,
            signing_key=str(priv), delete_archived=True, timeout=30
        ))
        self.assertEqual(res["count"], 1)  # event #2 protected by open incident
        self.assertEqual(res["deleted"], 1)
        arch_dir = Path(res["archive_directory"])
        ver = maintenance.verify_archive(argparse.Namespace(output=str(arch_dir), public_key=str(pub)))
        self.assertTrue(ver["signature_verified"])
        self.assertEqual(ver["count"], 1)

        # Active incident event + fresh event remain in DB
        conn = sqlite3.connect(str(db_file))
        remaining = [r[0] for r in conn.execute("SELECT id FROM events ORDER BY id").fetchall()]
        conn.close()
        self.assertEqual(remaining, [2, 3])

        # Tamper detection fails verify-archive
        payload = arch_dir / "events.jsonl.gz"
        data = bytearray(payload.read_bytes())
        data[-1] ^= 0xFF
        payload.write_bytes(bytes(data))
        with self.assertRaises(Exception):
            maintenance.verify_archive(argparse.Namespace(output=str(arch_dir), public_key=str(pub)))

        # Partition planner dry-run
        part = maintenance.ensure_partitions(argparse.Namespace(config=None, months_ahead=2, dry_run=True))
        self.assertFalse(part["applied"])
        self.assertEqual(len(part["partitions"]), 3)

        # Scheduled digest script on same SQLite DB
        rep_dir = self.root / "reports"
        rep_script = Path(__file__).resolve().parents[1] / "scripts/scheduled-report.py"
        out = subprocess.check_output([sys.executable, str(rep_script), "--db", str(db_file), "--output", str(rep_dir), "--hours", "48"], text=True)
        parsed = json.loads(out)
        self.assertTrue(parsed["ok"])
        self.assertTrue(Path(parsed["json_report"]).is_file())
        self.assertTrue(Path(parsed["html_report"]).is_file())


if __name__ == "__main__":
    unittest.main()
