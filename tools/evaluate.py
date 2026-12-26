#!/usr/bin/env python3
"""Measure detection coverage of a Wazuh SOC lab against Atomic Red Team runs.

Subcommands
    coverage  match each atomic run (runs.csv) to Wazuh alerts, write results
    baseline  count alerts in a clean (no-attack) window to measure noise
    compare   compare two labelled result sets (e.g. before/after tuning)

Alerts come from the Wazuh indexer (OpenSearch) or from an exported alerts.json
file (NDJSON, as written by the manager at /var/ossec/logs/alerts/alerts.json).
"""
import argparse
import csv
import json
import math
import os
import re
import statistics
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def parse_ts(value):
    """Parse ISO-8601 timestamps from Wazuh ('...+0000') or PowerShell ('...Z')."""
    text = str(value).strip()
    text = re.sub(r"Z$", "+00:00", text)
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def wilson(k, n, z=1.96):
    """95% Wilson score interval for a proportion. Returns (low, high)."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def mcnemar_exact(gained, lost):
    """Two-sided exact McNemar p-value on discordant pairs."""
    n = gained + lost
    if n == 0:
        return 1.0
    k = min(gained, lost)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def id_matches(alert_id, expected_ids):
    """True if an alert's ATT&CK id equals, is the parent of, or is a sub-technique of an expected id."""
    for exp in expected_ids:
        if not exp:
            continue
        parent = exp.split(".")[0]
        if alert_id == exp or alert_id == parent or alert_id.startswith(exp + "."):
            return True
    return False


def dig(doc, dotted, default=None):
    cur = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def normalise_alert(doc):
    mitre = dig(doc, "rule.mitre.id", []) or []
    if isinstance(mitre, str):
        mitre = [mitre]
    ts = doc.get("@timestamp") or doc.get("timestamp")
    return {
        "time": parse_ts(ts),
        "agent": dig(doc, "agent.name", ""),
        "rule_id": str(dig(doc, "rule.id", "")),
        "level": int(dig(doc, "rule.level", 0) or 0),
        "description": dig(doc, "rule.description", ""),
        "mitre": list(mitre),
    }


# --------------------------------------------------------------------------- #
# alert sources
# --------------------------------------------------------------------------- #


class FileSource:
    def __init__(self, path):
        self.alerts = []
        text = Path(path).read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("["):
            docs = json.loads(text)
        else:
            docs = [json.loads(line) for line in text.splitlines() if line.strip()]
        self.alerts = sorted((normalise_alert(d) for d in docs), key=lambda a: a["time"])

    def fetch(self, agent, start, end):
        return [a for a in self.alerts
                if (not agent or a["agent"] == agent) and start <= a["time"] <= end]


class IndexerSource:
    PAGE = 5000

    def __init__(self, url, user, password, verify):
        import requests  # imported lazily so file mode and tests need no dependency
        self.requests = requests
        self.url = url.rstrip("/")
        self.auth = (user, password)
        self.verify = verify

    def fetch(self, agent, start, end):
        must = [{"range": {"@timestamp": {"gte": iso(start), "lte": iso(end)}}}]
        if agent:
            must.append({"term": {"agent.name": agent}})
        body = {
            "size": self.PAGE,
            "sort": [{"@timestamp": "asc"}],
            "track_total_hits": True,
            "_source": ["@timestamp", "timestamp", "agent.name", "rule.id", "rule.level",
                        "rule.description", "rule.mitre.id"],
            "query": {"bool": {"filter": must}},
        }
        resp = self.requests.post(f"{self.url}/wazuh-alerts-*/_search", json=body,
                                  auth=self.auth, verify=self.verify, timeout=60)
        resp.raise_for_status()
        data = resp.json()["hits"]
        total = data["total"]["value"]
        if total > self.PAGE:
            print(f"warning: {total} alerts in window, only first {self.PAGE} read", file=sys.stderr)
        return [normalise_alert(h["_source"]) for h in data["hits"]]


def build_source(args):
    if args.alerts_file:
        return FileSource(args.alerts_file)
    url = os.environ.get("WAZUH_INDEXER_URL", "https://localhost:9200")
    user = os.environ.get("WAZUH_INDEXER_USER", "admin")
    password = os.environ.get("WAZUH_INDEXER_PASSWORD")
    if not password:
        sys.exit("error: set WAZUH_INDEXER_PASSWORD or pass --alerts-file")
    ca = os.environ.get("WAZUH_CA_CERT")
    verify = ca if ca else (False if args.insecure else True)
    return IndexerSource(url, user, password, verify)


# --------------------------------------------------------------------------- #
# coverage
# --------------------------------------------------------------------------- #


def load_techniques(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return {(r["technique"], r["test_name"]): r for r in csv.DictReader(fh)}


def evaluate_run(run, tech_row, source, grace, min_level):
    start = parse_ts(run["start_utc"])
    end = parse_ts(run["end_utc"]) + timedelta(seconds=grace)
    alerts = [a for a in source.fetch(run.get("host") or None, start - timedelta(seconds=2), end)
              if a["level"] >= min_level]
    expected = [tech_row["technique"], tech_row.get("legacy_technique", "")]
    mapped = [a for a in alerts if any(id_matches(m, expected) for m in a["mitre"])]
    first = min(mapped, key=lambda a: a["time"]) if mapped else None
    rules = {}
    for a in alerts:
        rules.setdefault(a["rule_id"], [a["description"], 0, a["level"]])[1] += 1
    top = sorted(rules.items(), key=lambda kv: -kv[1][1])[:3]
    return {
        "technique": tech_row["technique"],
        "legacy_technique": tech_row.get("legacy_technique", ""),
        "tactic": tech_row["tactic"],
        "test_name": tech_row["test_name"],
        "exit_status": run.get("exit_status", ""),
        "detected_mapped": bool(mapped),
        "detected_any": bool(alerts),
        "mttd_sec": round((first["time"] - start).total_seconds(), 1) if first else "",
        "alerts": len(alerts),
        "max_level": max((a["level"] for a in alerts), default=0),
        "top_rules": "; ".join(f"{rid}:{info[0]} x{info[1]}" for rid, info in top),
    }


def summarise(results):
    n = len(results)
    mapped = sum(r["detected_mapped"] for r in results)
    anyd = sum(r["detected_any"] for r in results)
    mttds = [float(r["mttd_sec"]) for r in results if r["mttd_sec"] != ""]
    lo, hi = wilson(mapped, n)
    alo, ahi = wilson(anyd, n)
    return {
        "tests": n,
        "detected_mapped": mapped,
        "detected_mapped_rate": mapped / n if n else 0,
        "detected_mapped_ci95": [lo, hi],
        "detected_any": anyd,
        "detected_any_rate": anyd / n if n else 0,
        "detected_any_ci95": [alo, ahi],
        "mttd_median_sec": statistics.median(mttds) if mttds else None,
        "mttd_mean_sec": statistics.fmean(mttds) if mttds else None,
        "missed_mapped": [f'{r["technique"]} {r["test_name"]}' for r in results if not r["detected_mapped"]],
    }


def pct(x):
    return f"{100 * x:.0f}%"


def write_results(outdir, label, results, summary, settings):
    outdir.mkdir(parents=True, exist_ok=True)
    with open(outdir / "results.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(results[0]))
        writer.writeheader()
        writer.writerows(results)
    (outdir / "summary.json").write_text(json.dumps({"label": label, "settings": settings,
                                                     **summary}, indent=2), encoding="utf-8")
    layer = {
        "name": f"SOC lab coverage ({label})",
        "versions": {"attack": "19", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Green = detected by a rule tagged with the technique, red = missed",
        "techniques": [
            {"techniqueID": r["technique"], "score": 1 if r["detected_mapped"] else 0,
             "color": "#66bb6a" if r["detected_mapped"] else "#ef5350", "comment": r["test_name"]}
            for r in results],
    }
    (outdir / "navigator_layer.json").write_text(json.dumps(layer, indent=2), encoding="utf-8")

    lines = [f"# Detection coverage: {label}", "",
             f"- Tests run: **{summary['tests']}**",
             f"- Detected by a rule mapped to the technique: **{summary['detected_mapped']}** "
             f"({pct(summary['detected_mapped_rate'])}, 95% CI {pct(summary['detected_mapped_ci95'][0])} to "
             f"{pct(summary['detected_mapped_ci95'][1])})",
             f"- Any alert in the window: **{summary['detected_any']}** ({pct(summary['detected_any_rate'])})",
             f"- Median time to detect (mapped alerts): "
             f"**{summary['mttd_median_sec'] if summary['mttd_median_sec'] is not None else 'n/a'} s**",
             f"- Window grace after each test: {settings['grace_sec']} s; minimum alert level: {settings['min_level']}",
             "", "| Technique | Test | Mapped | Any | MTTD (s) | Top rules |", "| --- | --- | --- | --- | --- | --- |"]
    for r in results:
        lines.append(f"| {r['technique']} | {r['test_name']} | {'yes' if r['detected_mapped'] else '**NO**'} | "
                     f"{'yes' if r['detected_any'] else 'no'} | {r['mttd_sec'] or '-'} | {r['top_rules'] or '-'} |")
    (outdir / "results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def cmd_coverage(args):
    techniques = load_techniques(args.techniques)
    source = build_source(args)
    results, skipped = [], 0
    with open(args.runs, newline="", encoding="utf-8-sig") as fh:
        for run in csv.DictReader(fh):
            row = techniques.get((run["technique"], run["test_name"]))
            if row is None:
                print(f"warning: run not in techniques.csv, skipped: {run['technique']} {run['test_name']}",
                      file=sys.stderr)
                skipped += 1
                continue
            if run.get("exit_status", "ok") not in ("ok", ""):
                print(f"note: {run['technique']} reported '{run['exit_status']}', counted as run", file=sys.stderr)
            results.append(evaluate_run(run, row, source, args.grace, args.min_level))
    if not results:
        sys.exit("error: no runs evaluated")
    summary = summarise(results)
    settings = {"grace_sec": args.grace, "min_level": args.min_level, "skipped_runs": skipped}
    write_results(Path(args.out) / args.label, args.label, results, summary, settings)
    print(json.dumps({k: v for k, v in summary.items() if k != "missed_mapped"}, indent=2))
    print(f"results written to {Path(args.out) / args.label}")


# --------------------------------------------------------------------------- #
# baseline and compare
# --------------------------------------------------------------------------- #


def cmd_baseline(args):
    start, end = parse_ts(args.start), parse_ts(args.end)
    hours = (end - start).total_seconds() / 3600
    if hours <= 0:
        sys.exit("error: --end must be after --start")
    alerts = [a for a in build_source(args).fetch(args.agent, start, end) if a["level"] >= args.min_level]
    rules = {}
    for a in alerts:
        rules.setdefault(a["rule_id"], {"description": a["description"], "count": 0})["count"] += 1
    top = sorted(rules.items(), key=lambda kv: -kv[1]["count"])[:10]
    out = {"label": args.label, "window_hours": round(hours, 2), "alerts": len(alerts),
           "alerts_per_hour": round(len(alerts) / hours, 2), "min_level": args.min_level,
           "top_rules": [{"rule_id": k, **v} for k, v in top]}
    outdir = Path(args.out) / args.label
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "baseline.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


def read_results(folder):
    with open(Path(folder) / "results.csv", newline="", encoding="utf-8") as fh:
        rows = {(r["technique"], r["test_name"]): r for r in csv.DictReader(fh)}
    baseline = None
    bpath = Path(folder) / "baseline.json"
    if bpath.exists():
        baseline = json.loads(bpath.read_text(encoding="utf-8"))
    return rows, baseline


def cmd_compare(args):
    before, b_base = read_results(args.before)
    after, a_base = read_results(args.after)
    shared = sorted(set(before) & set(after))
    if not shared:
        sys.exit("error: no tests in common")
    gained = [k for k in shared if before[k]["detected_mapped"] == "False" and after[k]["detected_mapped"] == "True"]
    lost = [k for k in shared if before[k]["detected_mapped"] == "True" and after[k]["detected_mapped"] == "False"]
    kb = sum(before[k]["detected_mapped"] == "True" for k in shared)
    ka = sum(after[k]["detected_mapped"] == "True" for k in shared)
    n = len(shared)
    p = mcnemar_exact(len(gained), len(lost))
    lines = ["# Before vs after tuning", "",
             f"- Paired tests: **{n}**",
             f"- Detection (mapped): **{kb}/{n} ({pct(kb / n)})** to **{ka}/{n} ({pct(ka / n)})**",
             f"- Gained: {len(gained)}, lost: {len(lost)}; exact McNemar p = {p:.3f} "
             "(small samples: treat as indicative, not proof)"]
    if b_base and a_base:
        b, a = b_base["alerts_per_hour"], a_base["alerts_per_hour"]
        change = f"{100 * (a - b) / b:+.0f}%" if b else "n/a"
        lines.append(f"- Benign-window alert rate: **{b}/h** to **{a}/h** ({change})")
    lines += ["", "| Technique | Test | Before | After |", "| --- | --- | --- | --- |"]
    for k in shared:
        tag = "gained" if k in gained else "LOST" if k in lost else ""
        lines.append(f"| {k[0]} | {k[1]} | {before[k]['detected_mapped']} | {after[k]['detected_mapped']} {tag} |")
    text = "\n".join(lines) + "\n"
    Path(args.output).write_text(text, encoding="utf-8")
    print(text)


# --------------------------------------------------------------------------- #


def add_source_args(p):
    p.add_argument("--alerts-file", help="NDJSON alerts.json exported from the manager (offline mode)")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification (lab only)")
    p.add_argument("--min-level", type=int, default=3, help="ignore alerts below this rule level")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("coverage", help="evaluate atomic runs against alerts")
    c.add_argument("--runs", default="data/runs.csv")
    c.add_argument("--techniques", default="data/techniques.csv")
    c.add_argument("--label", required=True, help="e.g. before, after")
    c.add_argument("--out", default="results")
    c.add_argument("--grace", type=int, default=120, help="seconds after test end to keep looking for alerts")
    add_source_args(c)
    c.set_defaults(func=cmd_coverage)

    b = sub.add_parser("baseline", help="alert rate in a no-attack window")
    b.add_argument("--label", required=True)
    b.add_argument("--start", required=True, help="ISO time, UTC")
    b.add_argument("--end", required=True)
    b.add_argument("--agent", default="", help="agent name (blank = all)")
    b.add_argument("--out", default="results")
    add_source_args(b)
    b.set_defaults(func=cmd_baseline)

    m = sub.add_parser("compare", help="compare two result folders")
    m.add_argument("--before", required=True)
    m.add_argument("--after", required=True)
    m.add_argument("--output", default="results/comparison.md")
    m.set_defaults(func=cmd_compare)

    args = ap.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
