#!/usr/bin/env python3
"""Build data/techniques.csv from the Atomic Red Team windows index.

Selection is explicit (technique id, test number) so every row is a deliberate,
documented choice. Names and GUIDs are read from the index so they cannot drift
from the upstream repo. Run:

    python3 tools/build_technique_list.py \
        --index /path/to/atomic-red-team/atomics/Indexes/Indexes-CSV/windows-index.csv \
        --commit <atomic-red-team commit> --out data/techniques.csv
"""
import argparse
import csv
import sys

# (technique id in ATT&CK v19 as used by Atomic Red Team, test number, legacy id, destructive)
# legacy = id that Wazuh 4.14 rules still tag (pre-v19). Empty = same id.
SELECTION = [
    ("T1059.003", 3, "", "no"),
    ("T1027", 2, "T1059.001", "no"),
    ("T1053.005", 2, "", "no"),
    ("T1053.005", 7, "", "no"),
    ("T1547.001", 1, "", "no"),
    ("T1547.001", 4, "", "no"),
    ("T1543.003", 2, "", "no"),
    ("T1546.003", 1, "", "no"),
    ("T1003.001", 2, "", "no"),
    ("T1003.002", 1, "", "no"),
    ("T1136.001", 4, "", "no"),
    ("T1218.011", 4, "", "no"),
    ("T1218.005", 2, "", "no"),
    ("T1218.010", 1, "", "no"),
    ("T1105", 7, "", "no"),
    ("T1197", 1, "", "no"),
    ("T1047", 5, "", "no"),
    ("T1047", 7, "", "no"),
    ("T1569.002", 1, "", "no"),
    ("T1021.002", 1, "", "no"),
    ("T1490", 1, "", "yes"),
    ("T1112", 7, "", "no"),
    ("T1082", 1, "", "no"),
    ("T1087.001", 8, "", "no"),
    ("T1016", 1, "", "no"),
    ("T1057", 2, "", "no"),
    ("T1055.001", 1, "", "no"),
    ("T1685.005", 1, "T1070.001", "yes"),
    ("T1685", 20, "T1562.001", "yes"),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--index", required=True)
    ap.add_argument("--commit", default="unknown")
    ap.add_argument("--out", default="data/techniques.csv")
    args = ap.parse_args()

    catalog = {}
    with open(args.index, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            catalog[(row["Technique #"], int(row["Test #"]))] = row

    rows, missing = [], []
    for tid, num, legacy, destructive in SELECTION:
        src = catalog.get((tid, num))
        if src is None:
            missing.append((tid, num))
            continue
        rows.append({
            "technique": tid,
            "legacy_technique": legacy,
            "test_number": num,
            "test_name": src["Test Name"],
            "test_guid": src["Test GUID"],
            "tactic": src["Tactic"],
            "executor": src["Executor Name"],
            "destructive": destructive,
            "index_commit": args.commit,
        })
    if missing:
        print(f"error: not in index: {missing}", file=sys.stderr)
        return 1
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"wrote {len(rows)} rows to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
