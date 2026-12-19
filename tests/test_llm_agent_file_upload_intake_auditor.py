import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from llm_agent_file_upload_intake_auditor import CHECKS, audit, grade, main, render_csv, verdict  # noqa: E402

ALL_ON = {key: True for key, *_ in CHECKS}
ALL_OFF = {key: False for key, *_ in CHECKS}


def posture(controls, criticality="high"):
    return {"organization": "Example", "llm_apps": [{"id": "doc-agent", "criticality": criticality, **controls}]}


class AuditTests(unittest.TestCase):
    def test_weights_sum_to_100(self):
        self.assertEqual(sum(w for _, _, w, _, _ in CHECKS), 100)

    def test_hardened_scores_100_no_findings(self):
        result = audit(posture(ALL_ON))
        self.assertEqual(result["overall_score"], 100.0)
        self.assertEqual(result["verdict"], "HARDENED")
        self.assertEqual(result["findings"], [])

    def test_all_off_scores_zero_critical(self):
        result = audit(posture(ALL_OFF))
        self.assertEqual(result["overall_score"], 0.0)
        self.assertEqual(result["verdict"], "CRITICAL")
        self.assertEqual(len(result["findings"]), len(CHECKS))

    def test_missing_controls_count_as_absent(self):
        result = audit(posture({}))
        self.assertEqual(result["overall_score"], 0.0)

    def test_findings_sorted_critical_first(self):
        result = audit(posture(ALL_OFF))
        severities = [f["severity"] for f in result["findings"]]
        self.assertEqual(severities[:3], ["critical", "critical", "critical"])

    def test_criticality_weights_overall(self):
        data = {"organization": "Example", "llm_apps": [
            {"id": "a", "criticality": "critical", **ALL_ON},
            {"id": "b", "criticality": "low", **ALL_OFF},
        ]}
        # (100*4 + 0*1) / 5 = 80
        self.assertEqual(audit(data)["overall_score"], 80.0)

    def test_grade_and_verdict_boundaries(self):
        self.assertEqual((grade(90), verdict(90)), ("A", "HARDENED"))
        self.assertEqual((grade(75), verdict(75)), ("B", "SUPERVISED"))
        self.assertEqual((grade(60), verdict(60)), ("C", "EXPOSED"))
        self.assertEqual((grade(40), verdict(40)), ("D", "UNGUARDED"))
        self.assertEqual((grade(39.9), verdict(39.9)), ("F", "CRITICAL"))

    def test_invalid_inputs_raise(self):
        with self.assertRaises(ValueError):
            audit({"llm_apps": []})
        with self.assertRaises(ValueError):
            audit(posture(ALL_ON, criticality="urgent"))
        with self.assertRaises(ValueError):
            audit(posture({"malware_scan_before_parse": "yes"}))
        with self.assertRaises(ValueError):
            audit({"llm_apps": [{"criticality": "low"}]})

    def test_csv_has_header_and_rows(self):
        text = render_csv(audit(posture(ALL_OFF)))
        lines = text.strip().splitlines()
        self.assertEqual(lines[0], "app_id,key,severity,weight,finding,remediation")
        self.assertEqual(len(lines), 1 + len(CHECKS))


class CliTests(unittest.TestCase):
    def run_cli(self, data, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(data, fh)
            path = fh.name
        return main([path, *extra])

    def test_fail_below_trips_exit_1(self):
        self.assertEqual(self.run_cli(posture(ALL_OFF), "--fail-below", "75"), 1)

    def test_fail_below_passes_exit_0(self):
        self.assertEqual(self.run_cli(posture(ALL_ON), "--fail-below", "75"), 0)

    def test_missing_file_exit_2(self):
        self.assertEqual(main(["/nonexistent/posture.json"]), 2)

    def test_shipped_examples_run(self):
        for name in ("sample-hardened", "sample-exposed", "sample-critical"):
            proc = subprocess.run(
                [sys.executable, str(ROOT / "llm_agent_file_upload_intake_auditor.py"),
                 str(ROOT / "examples" / f"{name}.json"), "--format", "json"],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            json.loads(proc.stdout)


if __name__ == "__main__":
    unittest.main()
