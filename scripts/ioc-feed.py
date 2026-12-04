#!/usr/bin/env python3
"""Parse local or HTTP(S) threat-intelligence IOC feeds and import them via siem-fleetctl."""
import argparse
import csv
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.request

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$")


def classify(token: str, forced_type: str):
    token = token.strip().strip('"').strip("'")
    if not token or token.startswith("#"):
        return None
    if forced_type != "auto":
        return (forced_type, token.lower().rstrip(".") if forced_type == "domain" else token)
    if SHA256_RE.match(token):
        return ("sha256", token.lower())
    if token.startswith(("http://", "https://")):
        return ("url", token)
    if "/" in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
            return ("cidr", str(net))
        except ValueError:
            pass
    try:
        addr = ipaddress.ip_address(token)
        return ("ip", str(addr))
    except ValueError:
        pass
    dom = token.lower().rstrip(".")
    if DOMAIN_RE.match(dom):
        return ("domain", dom)
    return None


def parse_lines(text: str, forced_type: str, source: str, expires: str):
    indicators = []
    seen = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Hostfile support: "0.0.0.0 evil.example" or "127.0.0.1 evil.example"
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
            candidate = parts[1]
            item = classify(candidate, "domain" if forced_type == "auto" else forced_type)
            if item and item not in seen:
                seen.add(item)
                indicators.append({"type": item[0], "value": item[1], "source": source, "expires": expires})
            continue
        # CSV or plain token
        tokens = next(csv.reader([line])) if "," in line else [line.split()[0]]
        for tok in tokens:
            item = classify(tok, forced_type)
            if item:
                if item not in seen:
                    seen.add(item)
                    indicators.append({"type": item[0], "value": item[1], "source": source, "expires": expires})
                break
    return indicators


def load_text(source_arg: str) -> str:
    if source_arg.startswith(("http://", "https://")):
        with urllib.request.urlopen(source_arg, timeout=30) as resp:
            return resp.read().decode("utf-8", errors="replace")
    return Path(source_arg).read_text(encoding="utf-8", errors="replace")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="Local IOC file or HTTP(S) feed URL")
    parser.add_argument("--type", default="auto", choices=["auto", "ip", "cidr", "domain", "sha256", "url"])
    parser.add_argument("--source", default="feed")
    parser.add_argument("--ttl-hours", type=int, default=0)
    parser.add_argument("--config", type=Path, help="Console JSON config to push batches via siem-fleetctl")
    parser.add_argument("--fleetctl", default="siem-fleetctl")
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    args = parser.parse_args()

    expires = ""
    if args.ttl_hours > 0:
        expires = (datetime.now(timezone.utc) + timedelta(hours=args.ttl_hours)).isoformat().replace("+00:00", "Z")

    text = load_text(args.input)
    indicators = parse_lines(text, args.type, args.source, expires)

    if args.output:
        args.output.write_text(json.dumps({"indicators": indicators}, indent=2), encoding="utf-8")

    imported_total = 0
    if args.config and indicators:
        for i in range(0, len(indicators), 5000):
            batch = indicators[i : i + 5000]
            with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tmp:
                json.dump({"indicators": batch}, tmp)
                tmp_path = Path(tmp.name)
            try:
                res = subprocess.run(
                    [args.fleetctl, "--config", str(args.config), "ioc.import", "--params", str(tmp_path)],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                out = json.loads(res.stdout)
                imported_total += int(out.get("imported", 0))
            finally:
                tmp_path.unlink(missing_ok=True)
    print(json.dumps({"parsed": len(indicators), "imported": imported_total}))


if __name__ == "__main__":
    main()

