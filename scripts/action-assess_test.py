"""End-to-end tests with a separate checkout and synthetic inputs only."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AssessAction(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.runner = Path(temp.name)
        self.repo = self.runner / "consumer repo"
        for folder in ("domains", "reference"):
            shutil.copytree(ROOT / "testdata/assessment" / folder, self.repo / folder)

    def invoke(self, expected, **settings):
        stage = Path(tempfile.mkdtemp(dir=self.runner))
        out, summary = stage / "outputs", stage / "summary"
        env = dict(PATH=os.environ["PATH"], GITHUB_WORKSPACE=str(self.repo),
                   GITHUB_STEP_SUMMARY=str(summary), GITHUB_OUTPUT=str(out),
                   RUNNER_TEMP=str(stage))
        env.update({"BOTRANGE_" + k.upper(): v for k, v in settings.items()})
        run = subprocess.run([sys.executable, "-I", ROOT / "scripts/action-assess.py",
                              ROOT / "bin/botrange"], cwd=self.repo, env=env,
                             capture_output=True, text=True)
        if expected is None:
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse(out.exists() or summary.exists())
            return
        self.assertEqual(run.returncode, 0, run.stderr)
        values = dict(line.split("=", 1) for line in out.read_text().splitlines())
        self.assertEqual(int(values["code"]), expected, run.stdout)
        bundle = Path(values["bundle"])
        self.assertTrue(bundle.resolve().is_relative_to(stage.resolve()))
        archive = Path(values["archive"])
        self.assertTrue(archive.resolve().is_relative_to(stage.resolve()))
        self.assertEqual(archive.suffix, ".brbundle")
        verified = subprocess.run([ROOT / "bin/botrange", "bundle", "verify", "--bundle", archive],
                                  capture_output=True, text=True)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn("authentication=unsigned", verified.stdout)
        report = json.loads((bundle / "assessment.json").read_text())
        self.assertTrue((bundle / "index.html").stat().st_size)
        files = {p.relative_to(bundle).as_posix() for p in bundle.rglob("*") if p.is_file()}
        self.assertEqual(files, {"index.html", "assessment.json"} |
                         {e["bundle_path"] for e in report["evidence"]})
        self.assertIn(f"code {expected}", summary.read_text())
        self.assertNotIn("synthetic-member", summary.read_text() + run.stdout + run.stderr)
        return values, summary.read_text()

    def test_pins_and_baseline(self):
        def digest(path):
            return hashlib.sha256(path.read_bytes()).hexdigest()

        control = "domains/scheduling-control.json"
        inputs = dict(investigation="domains/scheduling-observations.json",
                      workflows="domains/scheduling-workflows.yaml",
                      control=control, control_sha256=digest(self.repo / control))
        values, _ = self.invoke(0, **inputs)
        self.assertEqual((values["issues"], values["coverage"]), ("0", "100"))
        baseline = self.repo / "domains/prior.json"
        shutil.copyfile(Path(values["bundle"]) / "assessment.json", baseline)
        _, summary = self.invoke(0, **inputs, baseline_report="domains/prior.json",
                                 baseline_sha256=digest(baseline))
        self.assertIn("| Baseline |", summary)

    def test_thresholds(self):
        args = dict(investigation="domains/commerce-regression-observations.json",
                    workflows="domains/commerce-workflows.yaml", artifact_name="review-42")
        for severity, minimum, code in (("low", "100", 2), ("medium", "50", 2),
                                        ("high", "51", 3), ("high", "50", 0),
                                        ("none", "100", 3), ("critical", "50", 0)):
            with self.subTest(severity=severity, minimum=minimum):
                values, _ = self.invoke(code, **args, fail_severity=severity, minimum_coverage=minimum)
                self.assertEqual((values["issues"], values["coverage"]), ("1", "50"))

    def test_failure_reports(self):
        source = "reference/investigation.json"
        self.invoke(4, investigation=source, fail_severity="none", minimum_coverage="1")
        (self.repo / "reference/evidence/auth.json").write_text("{}")
        self.invoke(5, investigation=source, fail_severity="none", minimum_coverage="1")

    def test_named_required_workflow_policy(self):
        policy = self.repo / "policy.json"
        policy.write_text(json.dumps({
            "schema": "assessment-ci-policy.v1",
            "id": "required-workflows",
            "required_workflows": ["place-order", "view-catalog"],
            "exceptions": [],
        }))
        args = dict(investigation="domains/commerce-regression-observations.json",
                    workflows="domains/commerce-workflows.yaml", ci_policy="policy.json",
                    minimum_coverage="50")
        _, summary = self.invoke(3, **args)
        self.assertIn("required-workflows · blocked", summary)

    def test_invalid_inputs(self):
        outside = self.runner / "outside.json"
        outside.write_text("{}")
        (self.repo / "link").symlink_to(outside)
        for path in ("", "../outside.json", "link", str(outside), "missing", "domains"):
            self.invoke(None, investigation=path)
        for key, value in (("minimum_coverage", "0"), ("minimum_coverage", "101"),
                           ("artifact_name", "../test"), ("fail_severity", "typo"),
                           ("control", "domains/scheduling-control.json"),
                           ("baseline_sha256", "a" * 64)):
            self.invoke(None, investigation="domains/scheduling-observations.json", **{key: value})


if __name__ == "__main__":
    unittest.main()
