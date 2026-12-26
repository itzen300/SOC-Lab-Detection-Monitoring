"""Offline tests for tools/evaluate.py using synthetic alerts (no Wazuh needed)."""
import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evaluate as ev  # noqa: E402

TECH = [
    {"technique": "T1053.005", "legacy_technique": "", "test_name": "Scheduled task Local",
     "tactic": "execution", "test_number": "2"},
    {"technique": "T1685", "legacy_technique": "T1562.001", "test_name": "Tamper with Windows Defender Command Prompt",
     "tactic": "defense-impairment", "test_number": "20"},
    {"technique": "T1057", "legacy_technique": "", "test_name": "Process Discovery - tasklist",
     "tactic": "discovery", "test_number": "2"},
]


def alert(ts, mitre, level=7, agent="win-victim", rid="92000"):
    return {"timestamp": ts, "agent": {"name": agent},
            "rule": {"id": rid, "level": level, "description": "d " + rid, "mitre": {"id": mitre}}}


class Helpers(unittest.TestCase):
    def test_parse_ts_formats(self):
        a = ev.parse_ts("2026-12-22T10:00:00.123+0000")
        b = ev.parse_ts("2026-12-22T10:00:00.123Z")
        self.assertEqual(a, b)

    def test_wilson_known_value(self):
        lo, hi = ev.wilson(20, 25)
        self.assertAlmostEqual(lo, 0.609, places=2)
        self.assertAlmostEqual(hi, 0.911, places=2)
        self.assertEqual(ev.wilson(0, 0), (0.0, 0.0))

    def test_mcnemar(self):
        self.assertEqual(ev.mcnemar_exact(0, 0), 1.0)
        self.assertAlmostEqual(ev.mcnemar_exact(8, 0), 0.0078125, places=6)
        self.assertEqual(ev.mcnemar_exact(3, 3), 1.0)

    def test_id_matching_parent_and_legacy(self):
        self.assertTrue(ev.id_matches("T1053", ["T1053.005"]))
        self.assertTrue(ev.id_matches("T1053.005", ["T1053.005"]))
        self.assertTrue(ev.id_matches("T1562.001", ["T1685", "T1562.001"]))
        self.assertFalse(ev.id_matches("T1059", ["T1053.005"]))
        self.assertFalse(ev.id_matches("T1053.002", ["T1053.005"]))


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        t = self.tmp
        with open(t / "techniques.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(TECH[0]))
            w.writeheader()
            w.writerows(TECH)
        runs = [
            {"run_id": "1", "technique": "T1053.005", "test_name": "Scheduled task Local",
             "start_utc": "2026-12-22T10:00:00Z", "end_utc": "2026-12-22T10:00:10Z", "exit_status": "ok", "host": "win-victim"},
            {"run_id": "2", "technique": "T1685", "test_name": "Tamper with Windows Defender Command Prompt",
             "start_utc": "2026-12-22T10:05:00Z", "end_utc": "2026-12-22T10:05:10Z", "exit_status": "ok", "host": "win-victim"},
            {"run_id": "3", "technique": "T1057", "test_name": "Process Discovery - tasklist",
             "start_utc": "2026-12-22T10:10:00Z", "end_utc": "2026-12-22T10:10:05Z", "exit_status": "ok", "host": "win-victim"},
        ]
        with open(t / "runs.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(runs[0]))
            w.writeheader()
            w.writerows(runs)
        alerts = [
            alert("2026-12-22T10:00:04.000+0000", ["T1053"]),                    # parent id counts, MTTD 4 s
            alert("2026-12-22T10:05:30.000+0000", ["T1562.001"], rid="92001"),   # legacy id, inside grace
            alert("2026-12-22T10:10:02.000+0000", ["T1082"], rid="92002"),       # unrelated id: any, not mapped
            alert("2026-12-22T10:10:03.000+0000", ["T1057"], level=2, rid="9"),  # below min level
            alert("2026-12-22T10:00:05.000+0000", ["T1053"], agent="other"),     # other host
        ]
        (t / "alerts.json").write_text("\n".join(json.dumps(a) for a in alerts))

    def run_cov(self, label):
        ev.main(["coverage", "--runs", str(self.tmp / "runs.csv"), "--techniques", str(self.tmp / "techniques.csv"),
                 "--alerts-file", str(self.tmp / "alerts.json"), "--label", label, "--out", str(self.tmp / "res")])
        return self.tmp / "res" / label

    def test_coverage_numbers(self):
        out = self.run_cov("before")
        summary = json.loads((out / "summary.json").read_text())
        self.assertEqual(summary["tests"], 3)
        self.assertEqual(summary["detected_mapped"], 2)
        self.assertEqual(summary["detected_any"], 3)
        self.assertEqual(summary["mttd_median_sec"], 17.0)  # (4 s and 30 s) / 2
        self.assertEqual(summary["missed_mapped"], ["T1057 Process Discovery - tasklist"])
        layer = json.loads((out / "navigator_layer.json").read_text())
        self.assertEqual(len(layer["techniques"]), 3)

    def test_baseline_and_compare(self):
        before = self.run_cov("before")
        ev.main(["baseline", "--label", "before", "--start", "2026-12-22T09:00:00Z", "--end", "2026-12-22T11:00:00Z",
                 "--alerts-file", str(self.tmp / "alerts.json"), "--out", str(self.tmp / "res")])
        base = json.loads((before / "baseline.json").read_text())
        self.assertEqual(base["alerts"], 4)           # level>=3 alerts across all agents
        self.assertEqual(base["alerts_per_hour"], 2.0)
        # an "after" run where the previously missed test is now detected
        extra = alert("2026-12-22T10:10:01.000+0000", ["T1057"], rid="100100")
        with open(self.tmp / "alerts.json", "a") as fh:
            fh.write("\n" + json.dumps(extra))
        after = self.run_cov("after")
        out = self.tmp / "cmp.md"
        ev.main(["compare", "--before", str(before), "--after", str(after), "--output", str(out)])
        text = out.read_text()
        self.assertIn("2/3 (67%)", text)
        self.assertIn("3/3 (100%)", text)
        self.assertIn("Gained: 1, lost: 0", text)


if __name__ == "__main__":
    unittest.main()
