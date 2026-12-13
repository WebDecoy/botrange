"""Runner adapter for offline assessments. Enforce the result after artifact upload."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

RESULTS = {
    0: ("Passed", "Review any findings below the configured threshold."),
    2: ("Confirmed issue", "Review the finding, its reproduction and the retest condition."),
    3: ("Insufficient evidence", "Check workflow coverage, missing evidence and baseline compatibility."),
    4: ("Execution failure", "Review tooling failures before drawing a product conclusion."),
    5: ("Integrity failure", "Verify the pinned files and evidence digests before using this report."),
}


def setting(name, default=""):
    return os.environ.get("BOTRANGE_" + name.upper().replace("-", "_"), default)


def repository_file(root, name):
    raw = setting(name)
    if not raw:
        return None
    path = Path(raw)
    if path.is_absolute() or ".." in path.parts or any(ord(ch) < 32 for ch in raw):
        raise ValueError(f"{name} must be a repository-relative path")
    resolved = (root / path).resolve()
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError(f"{name} must resolve to a regular file inside the workspace")
    return str(resolved)


def validate_bundle(bundle, report):
    # Only publish files created in the fresh runner directory. Reject links,
    # unexpected files and any evidence paths outside the fixed layout.
    if report.get("schema") != "assessment.v1":
        raise ValueError("unexpected report format")
    allowed = {"assessment.json", "index.html", "evidence"}
    for item in report["evidence"]:
        name = item["bundle_path"]
        if not re.fullmatch(r"evidence/[a-z][a-z0-9_-]{0,127}\.json", name):
            raise ValueError("unexpected evidence filename")
        allowed.add(name)
    seen = set()
    for path in bundle.rglob("*"):
        name = path.relative_to(bundle).as_posix()
        if path.is_symlink() or not (path.is_dir() if name == "evidence" else path.is_file()):
            raise ValueError("invalid report bundle entry")
        seen.add(name)
    if seen != allowed:
        raise ValueError("unexpected or missing report files")


def assess(binary):
    root = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    severity = setting("fail-severity", "low")
    minimum = setting("minimum-coverage", "100")
    if severity not in ("low", "medium", "high", "critical", "none"):
        raise ValueError("invalid fail-severity")
    if not re.fullmatch(r"[1-9][0-9]?|100", minimum):
        raise ValueError("minimum-coverage must be an integer from 1 to 100")
    artifact = setting("artifact-name")
    if artifact and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", artifact):
        raise ValueError("artifact-name must start with a letter or digit and use letters, numbers, dot, dash or underscore")
    if not (setting("investigation") or setting("discovery")):
        raise ValueError("assess requires investigation or discovery")
    args = [binary, "assess", "--ci", "--ci-fail-severity", severity, "--ci-min-coverage", minimum]
    for name in ("investigation", "discovery", "workflows", "control", "baseline-report", "ci-policy"):
        source = repository_file(root, name)
        if source:
            args.extend(["--baseline" if name == "baseline-report" else "--" + name, source])
    for name, flag in (("baseline-report", "baseline-sha256"), ("control", "control-sha256")):
        pin = setting(flag)
        if bool(setting(name)) != bool(pin) or (pin and not re.fullmatch("[a-f0-9]{64}", pin)):
            raise ValueError(f"{name} and a valid {flag} must be supplied together")
        if pin:
            args.extend(["--" + flag, pin])

    stage = Path(tempfile.mkdtemp(prefix="botrange-report-", dir=os.environ["RUNNER_TEMP"]))
    bundle = stage / "assessment"
    # CLI messages can contain text from inputs. Keep them out of runner commands
    # and the job summary. Only fixed labels and numeric metrics are surfaced.
    result = subprocess.run([*args, "--output-dir", bundle], cwd=root,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
    code = result.returncode
    if code not in RESULTS:
        raise ValueError("assessment failed before generating a report. Check input schemas, paths and digest pins")
    report = json.loads((bundle / "assessment.json").read_text(encoding="utf-8"))
    validate_bundle(bundle, report)
    archive = stage / "assessment.brbundle"
    subprocess.run([binary, "bundle", "create", "--source", bundle, "--output", archive],
                   cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=60, check=True)
    subprocess.run([binary, "bundle", "verify", "--bundle", archive],
                   cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=60, check=True)
    label, next_step = RESULTS[code]
    coverage = report["coverage"]["workflows"]
    percent = "unknown"
    fraction = "Unknown denominator"
    if coverage["total_known"]:
        percent = str(int(coverage["percent"]))
        fraction = f'{int(coverage["observed"])} / {int(coverage["total"])} ({percent}%)'
    counts = {level: 0 for level in ("critical", "high", "medium", "low")}
    issues = report["unique_issues"]
    for issue in issues:
        counts[issue["severity"]] += 1
    summary = [
        f"## BotRange assessment · {label}", "",
        "| Measure | Result |", "| --- | --- |",
        f"| Workflows assessed | {fraction} |",
        f"| Confirmed issues | {len(issues)} |",
        "| Severity | " + " · ".join(f"{n} {s}" for s, n in counts.items()) + " |",
        f'| Tooling failures | {len(report["tooling_failures"])} |',
        f'| Evidence integrity errors | {len(report["integrity_errors"])} |',
        f"| Gate | Severity {severity} · minimum coverage {minimum}% · code {code} |",
    ]
    if report.get("comparison"):
        comparison = report["comparison"]
        fields = ("new", "persistent", "resolved", "coverage_lost", "inconclusive", "incomparable")
        summary.append("| Baseline | " + " · ".join(
            f"{int(comparison[k])} {k.replace('_', ' ')}" for k in fields) + " |")
    if report.get("ci_policy"):
        policy = report["ci_policy"]
        summary.append(f'| Workflow policy | {policy["policy_id"]} · {"blocked" if policy["blocked"] else "satisfied"} |')
    summary.extend(["", next_step, "",
                    "Open the downloaded ZIP with **Import report** in `botrange ui`. The reader verifies every inventory digest and labels the bundle unsigned."
                    if artifact else "Artifact upload is disabled. The bundle is available to later steps in this job.", ""])
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
        print("\n".join(summary), file=out)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        print(f"code={code}\nissues={len(issues)}\ncoverage={percent}\nbundle={bundle}\narchive={archive}", file=out)
    print(f"BotRange assessment · {label} · {len(issues)} confirmed · {fraction} · code {code}")


if __name__ == "__main__":
    try:
        assess(sys.argv[1])
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, KeyError, TypeError, RuntimeError, json.JSONDecodeError):
        sys.exit("BotRange could not prepare a valid assessment bundle.")
    except ValueError as exc:
        sys.exit(str(exc))
