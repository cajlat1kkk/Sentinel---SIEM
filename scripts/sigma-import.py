#!/usr/bin/env python3
"""Convert Sigma YAML rules into Sentinel detection JSON and optionally import via siem-fleetctl."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import yaml

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "cidr", "all", "exists"}
LEVEL_MAP = {
    "informational": "info",
    "info": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def validate_sigma_rule(doc):
    if not isinstance(doc, dict):
        return None, "Not a YAML mapping"
    if doc.get("action") in ("global", "correlation"):
        return None, f"Unsupported Sigma action: {doc.get('action')}"
    title = str(doc.get("title", "")).strip()
    rule_id = str(doc.get("id", "")).strip() or re.sub(r"[^a-zA-Z0-9_-]+", "-", title.lower()).strip("-")[:64]
    if not rule_id or not title:
        return None, "Missing id or title"
    level = LEVEL_MAP.get(str(doc.get("level", "medium")).strip().lower())
    if not level:
        return None, f"Unsupported level: {doc.get('level')}"
    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        return None, "Missing detection or condition"
    cond = detection["condition"]
    if not isinstance(cond, str) or not cond.strip():
        return None, "Condition must be a non-empty string"
    if "|" in cond or re.search(r"\bnear\b", cond, re.IGNORECASE):
        return None, f"Unsupported Sigma aggregation/near in condition: {cond}"
    if "timeframe" in detection:
        return None, "Unsupported Sigma timeframe"

    converted_det = {"condition": cond.strip()}
    for sel_name, sel_val in detection.items():
        if sel_name == "condition":
            continue
        if isinstance(sel_val, dict):
            for k in sel_val:
                parts = str(k).split("|")
                for mod in parts[1:]:
                    if mod.lower() not in SUPPORTED_MODIFIERS:
                        return None, f"Unsupported modifier: {mod}"
            converted_det[sel_name] = sel_val
        elif isinstance(sel_val, list):
            if sel_val and isinstance(sel_val[0], dict):
                for item in sel_val:
                    if not isinstance(item, dict):
                        return None, f"Mixed selection types in {sel_name}"
                    for k in item:
                        for mod in str(k).split("|")[1:]:
                            if mod.lower() not in SUPPORTED_MODIFIERS:
                                return None, f"Unsupported modifier: {mod}"
            converted_det[sel_name] = sel_val
        else:
            return None, f"Unsupported selection structure for {sel_name}"

    out = {
        "id": rule_id,
        "title": title,
        "level": level,
        "detection": converted_det,
    }
    if isinstance(doc.get("tags"), list):
        out["tags"] = [str(t) for t in doc["tags"] if t]
    if isinstance(doc.get("logsource"), dict):
        ls = {}
        for k in ("product", "service", "category"):
            if doc["logsource"].get(k):
                ls[k] = str(doc["logsource"][k])
        if ls:
            out["logsource"] = ls
    if isinstance(doc.get("threshold"), dict):
        out["threshold"] = doc["threshold"]
    if isinstance(doc.get("outside_hours"), dict):
        out["outside_hours"] = doc["outside_hours"]
    return out, None


def collect_files(target: Path):
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(p for p in target.rglob("*") if p.suffix.lower() in (".yml", ".yaml"))
    raise SystemExit(f"Input not found: {target}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Sigma YAML file or directory")
    parser.add_argument("--output", type=Path, help="Write converted JSON payload to file")
    parser.add_argument("--config", type=Path, help="Console JSON config to import directly via siem-fleetctl")
    parser.add_argument("--fleetctl", default="siem-fleetctl", help="Path to siem-fleetctl binary")
    args = parser.parse_args()

    files = collect_files(args.input)
    converted = []
    skipped = []
    for path in files:
        try:
            docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except Exception as exc:
            skipped.append((str(path), f"YAML parse error: {exc}"))
            continue
        if len(docs) != 1:
            skipped.append((str(path), f"Expected 1 YAML document, got {len(docs)}"))
            continue
        rule, err = validate_sigma_rule(docs[0])
        if err:
            skipped.append((str(path), err))
        else:
            converted.append(rule)

    payload = {"rules": converted}
    if args.output:
        args.output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"Converted: {len(converted)}, skipped: {len(skipped)}")
    for path, reason in skipped:
        print(f"  SKIP {path}: {reason}", file=sys.stderr)

    if args.config and converted:
        with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tmp:
            json.dump(payload, tmp, ensure_ascii=False)
            tmp_path = Path(tmp.name)
        try:
            res = subprocess.run(
                [args.fleetctl, "--config", str(args.config), "detections.import", "--params", str(tmp_path)],
                check=True,
                capture_output=True,
                text=True,
            )
            print(res.stdout.strip())
        finally:
            tmp_path.unlink(missing_ok=True)
    elif not args.output and not args.config:
        print(json.dumps(payload, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
