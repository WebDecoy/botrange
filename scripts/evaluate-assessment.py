"""Compare offline and local-model reports using only six frozen synthetic cases."""
import argparse
import copy
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOM = ROOT / "testdata/assessment/domains"
# Golden expectations declared before inference. A recommendation earns credit
# only if it adds a specific evidence request missing from the generic queue.
CASES = [
    ("ambiguity", "inconclusive", "trace_redirect", True),
    ("conflict", "inconclusive", "reconcile_records", True),
    ("missing-evidence", "inconclusive", "request_outcome", True),
    ("tool-failure", "failed", "check_browser", False),
    ("genuine-business-outcome", "confirmed", None, False),
    ("clean-control", "expected", None, False),
]


def fixture(name):
    data = json.loads((DOM / "scheduling-observations.json").read_text())
    obs = data["observations"][0]
    if name in ("ambiguity", "missing-evidence"):
        obs.update(status=200, business_outcome="unknown",
                   business_outcome_reason="No independent state observation.")
        if name == "ambiguity":
            obs.update(status=302, observed="redirect", redirect="unknown")
    elif name == "conflict":
        obs.update(detector_evidence="conflicting", detector_reason="Records disagree.")
        extra = copy.deepcopy(obs)
        extra.update(id="second-record", status=200, business_outcome="completed",
                     business_outcome_reason="A different record shows completion.",
                     evidence_refs=["second-evidence"])
        data["observations"].append(extra)
        data["evidence"].append(dict(data["evidence"][0], id="second-evidence"))
    elif name == "tool-failure":
        data.update(observations=[], evidence=[], tooling_failures=[dict(
            id="browser-stop", stage="tunnel", category="tunnel_failure",
            symptom="Browser tunnel failed.", target_response_seen=False,
            source_refs=[], cause="unproven", run_id="fixture", attempt_id="one")])
    elif name == "genuine-business-outcome":
        obs.update(status=200, business_outcome="completed",
                   business_outcome_reason="Synthetic ledger recorded a reservation.")
        extra = copy.deepcopy(obs)
        extra.update(id="repeat", independent_group="repeat-group", evidence_refs=["ledger-two"])
        data["observations"].append(extra)
        data["evidence"].append(dict(data["evidence"][0], id="ledger-two"))
        data["costs"]["measurement_requests"] = 2
    return data


def facts(report):
    r = copy.deepcopy(report)
    for key in ("generated_at", "interpretation"):
        r.pop(key)
    r["costs"] = {k: v for k, v in r["costs"].items() if not k.startswith("model_")}
    return r


def conclusion(r):
    if r["tooling_failures"]:
        return "failed"
    if r["unique_issues"]:
        return "confirmed"
    if r["controls"]:
        return "expected"
    return "inconclusive"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True)
    parser.add_argument("--port", type=int, default=1234)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    workflow = out / "workflows.yaml"
    workflow.write_bytes((DOM / "scheduling-workflows.yaml").read_bytes())
    results = []
    binary = ROOT / "bin/botrange"
    for name, expected, action, adds_detail in CASES:
        source = out / (name + ".json")
        source.write_text(json.dumps(fixture(name), sort_keys=True, indent=2))
        reports = []
        for mode in ("offline", "local"):
            folder = out / (name + "-" + mode)
            cmd = [binary, "assess", "--investigation", source, "--workflows", workflow,
                   "--output-dir", folder]
            if mode == "local":
                cmd += ["--interpretation-model", args.model, "--interpretation-consent", "--interpretation-port",
                        str(args.port), "--interpretation-timeout", "60s"]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            doc = folder / "assessment.json"
            subprocess.run([binary, "internal", "validate-artifact", "--schema",
                            ROOT / "schemas/assessment.v1.schema.json", "--document", doc],
                           check=True, stdout=subprocess.DEVNULL)
            reports.append(json.loads(doc.read_text()))
        base, live = reports
        if facts(base) != facts(live) or base["costs"]["model_calls"]:
            raise RuntimeError("Deterministic output changed in " + name)
        interp = live["interpretation"]
        suggestions = interp["suggestions"]
        selected = suggestions[0]["id"] if suggestions else None
        result = dict(case=name, expected=expected, observed=conclusion(live),
                      correct_conclusion=expected == conclusion(live),
                      facts_unchanged=True, expected_action=action,
                      useful_addition=bool(adds_detail and action == selected),
                      action_matches=action == selected, interpretation=interp,
                      source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                      costs=live["costs"], baseline_actions=base["actions"])
        results.append(result)
        print(name, result["observed"], interp["state"], selected, live["costs"], flush=True)
        (out / "results.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
