#!/usr/bin/env python3
"""Generate scheduled JSON + HTML security digest reports from Sentinel SIEM storage."""
import argparse
from datetime import datetime, timedelta, timezone
import html
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys


def _load_maintenance():
    path = Path(__file__).with_name("sentinel-maintenance.py")
    spec = importlib.util.spec_from_file_location("sentinel_maintenance", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _query_sqlite(db_path: Path, cutoff_iso: str, now_iso: str) -> dict:
    if not db_path.is_file():
        raise ValueError("SQLite database file not found")
    conn = sqlite3.connect(str(db_path))
    try:
        events_total = int(conn.execute("SELECT COUNT(*) FROM events WHERE time >= ?", (cutoff_iso,)).fetchone()[0])
        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) FROM events WHERE time >= ? GROUP BY severity ORDER BY COUNT(*) DESC",
            (cutoff_iso,),
        ).fetchall()
        top_hosts = conn.execute(
            "SELECT host, COUNT(*) AS cnt FROM events WHERE time >= ? GROUP BY host ORDER BY cnt DESC LIMIT 10",
            (cutoff_iso,),
        ).fetchall()
        inc_status = conn.execute("SELECT status, COUNT(*) FROM incidents GROUP BY status").fetchall()
        inc_sev = conn.execute(
            "SELECT severity, COUNT(*) FROM incidents WHERE status IN ('open','investigating','New','In Progress') GROUP BY severity"
        ).fetchall()
        sla_overdue = int(
            conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status IN ('open','investigating','New','In Progress') AND sla_due != '' AND sla_due < ?",
                (now_iso,),
            ).fetchone()[0]
        )
        try:
            devices_total = int(conn.execute("SELECT COUNT(*) FROM fleet_devices WHERE revoked = 0").fetchone()[0])
        except sqlite3.OperationalError:
            devices_total = 0
        try:
            isolated_total = int(
                conn.execute("SELECT COUNT(*) FROM endpoint_isolation WHERE isolated = 1").fetchone()[0]
            )
        except sqlite3.OperationalError:
            isolated_total = 0
        try:
            blocked_ips = int(conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0])
        except sqlite3.OperationalError:
            blocked_ips = 0
    finally:
        conn.close()
    return {
        "events_in_window": events_total,
        "events_by_severity": [{"severity": r[0], "count": int(r[1])} for r in sev_rows],
        "top_hosts": [{"host": r[0], "count": int(r[1])} for r in top_hosts],
        "incidents_by_status": [{"status": r[0], "count": int(r[1])} for r in inc_status],
        "open_incidents_by_severity": [{"severity": r[0], "count": int(r[1])} for r in inc_sev],
        "sla_overdue_open": sla_overdue,
        "devices_active": devices_total,
        "devices_isolated": isolated_total,
        "blocked_ips": blocked_ips,
    }


def _query_postgres(config_path: Path, cutoff_iso: str, now_iso: str) -> dict:
    maint = _load_maintenance()
    config = maint.read_json(config_path)
    sql = f"""
    SELECT json_build_object(
      'events_in_window', (SELECT COUNT(*) FROM events WHERE time >= :'cutoff'),
      'events_by_severity', COALESCE((SELECT json_agg(row_to_json(t)) FROM (SELECT severity, COUNT(*)::int AS count FROM events WHERE time >= :'cutoff' GROUP BY severity ORDER BY count DESC) t), '[]'::json),
      'top_hosts', COALESCE((SELECT json_agg(row_to_json(t)) FROM (SELECT host, COUNT(*)::int AS count FROM events WHERE time >= :'cutoff' GROUP BY host ORDER BY count DESC LIMIT 10) t), '[]'::json),
      'incidents_by_status', COALESCE((SELECT json_agg(row_to_json(t)) FROM (SELECT status, COUNT(*)::int AS count FROM incidents GROUP BY status) t), '[]'::json),
      'open_incidents_by_severity', COALESCE((SELECT json_agg(row_to_json(t)) FROM (SELECT severity, COUNT(*)::int AS count FROM incidents WHERE status IN ('open','investigating','New','In Progress') GROUP BY severity) t), '[]'::json),
      'sla_overdue_open', (SELECT COUNT(*)::int FROM incidents WHERE status IN ('open','investigating','New','In Progress') AND sla_due != '' AND sla_due < :'now_iso'),
      'devices_active', COALESCE((SELECT COUNT(*)::int FROM fleet_devices WHERE revoked = 0), 0),
      'devices_isolated', COALESCE((SELECT COUNT(*)::int FROM endpoint_isolation WHERE isolated = 1), 0),
      'blocked_ips', COALESCE((SELECT COUNT(*)::int FROM blocked_ips), 0)
    )::text;
    """
    with maint.database_environment(config) as env:
        out = maint.run(
            ["psql", "-X", "--no-password", "-v", "ON_ERROR_STOP=1",
             "-v", f"cutoff={cutoff_iso}", "-v", f"now_iso={now_iso}", "-Atc", sql],
            60, env,
        ).strip()
    return json.loads(out)


def render_html(summary: dict) -> str:
    rows_hosts = "".join(
        f"<tr><td>{html.escape(str(h['host']))}</td><td>{int(h['count'])}</td></tr>"
        for h in summary.get("top_hosts", [])
    ) or "<tr><td colspan='2'>No events in window</td></tr>"
    rows_inc = "".join(
        f"<tr><td>{html.escape(str(i['status']))}</td><td>{int(i['count'])}</td></tr>"
        for i in summary.get("incidents_by_status", [])
    ) or "<tr><td colspan='2'>No incidents</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sentinel SIEM Digest — {html.escape(summary['generated_utc'])}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#f5f2ef;color:#171514;margin:32px;}}
.card{{background:#ffffff;border-radius:16px;padding:20px;margin-bottom:18px;box-shadow:0 4px 16px rgba(0,0,0,.06);}}
h1{{margin:0 0 6px;}}
.muted{{color:#6b645e;font-size:13px;}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:18px 0;}}
.kpi{{background:#f8f5f2;padding:14px;border-radius:12px;}}
.kpi .val{{font-size:26px;font-weight:700;}}
table{{width:100%;border-collapse:collapse;}}
th,td{{text-align:left;padding:8px;border-bottom:1px solid #eee;}}
</style>
</head>
<body>
<div class="card">
  <h1>Sentinel SIEM Security Digest</h1>
  <div class="muted">Generated: {html.escape(summary['generated_utc'])} · Window: last {int(summary['hours'])}h (from {html.escape(summary['cutoff_utc'])})</div>
  <div class="grid">
    <div class="kpi"><div>Events in window</div><div class="val">{int(summary['events_in_window'])}</div></div>
    <div class="kpi"><div>SLA overdue (open)</div><div class="val">{int(summary['sla_overdue_open'])}</div></div>
    <div class="kpi"><div>Managed endpoints</div><div class="val">{int(summary['devices_active'])} (isolated: {int(summary['devices_isolated'])})</div></div>
    <div class="kpi"><div>Active SOAR IP blocks</div><div class="val">{int(summary['blocked_ips'])}</div></div>
  </div>
</div>
<div class="card">
  <h2>Incidents by status</h2>
  <table><thead><tr><th>Status</th><th>Count</th></tr></thead><tbody>{rows_inc}</tbody></table>
</div>
<div class="card">
  <h2>Top hosts by event volume</h2>
  <table><thead><tr><th>Host</th><th>Events</th></tr></thead><tbody>{rows_hosts}</tbody></table>
</div>
</body>
</html>
"""


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Output directory for digest reports")
    parser.add_argument("--config", help="Server configuration JSON (PostgreSQL)")
    parser.add_argument("--db", help="SQLite database path")
    parser.add_argument("--hours", type=int, default=24)
    args = parser.parse_args()
    try:
        if bool(args.config) == bool(args.db):
            raise ValueError("Specify either --config or --db")
        if not 1 <= args.hours <= 8760:
            raise ValueError("hours must be 1..8760")
        now_dt = datetime.now(timezone.utc)
        cutoff_dt = now_dt - timedelta(hours=args.hours)
        now_iso = now_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        cutoff_iso = cutoff_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        stats = (
            _query_sqlite(Path(args.db), cutoff_iso, now_iso)
            if args.db
            else _query_postgres(Path(args.config), cutoff_iso, now_iso)
        )
        summary = {"generated_utc": now_iso, "cutoff_utc": cutoff_iso, "hours": args.hours, **stats}
        out_dir = Path(args.output).absolute()
        out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        stamp = now_dt.strftime("%Y%m%dT%H%M%SZ")
        json_path = out_dir / f"sentinel-digest-{stamp}.json"
        html_path = out_dir / f"sentinel-digest-{stamp}.html"
        json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        json_path.chmod(0o600)
        html_path.write_text(render_html(summary), encoding="utf-8")
        html_path.chmod(0o600)
        print(json.dumps({"ok": True, "json_report": str(json_path), "html_report": str(html_path), **summary},
                         ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError) as err:
        print(json.dumps({"ok": False, "error": str(err)}, ensure_ascii=False, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
