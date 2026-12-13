"""Run the frozen synthetic benchmark. By default only the offline CLI runs."""
import argparse
import csv
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LABELS = ROOT / "testdata/assessment/benchmark-v1.csv"
HELDOUT = ROOT / "testdata/assessment/heldout-v1.csv"
CLI = ROOT / "bin/botrange"
EXIT = dict(issue=2, control=0, gap=3, tool=4)
# Status, observed access, business outcome, detector evidence.
EVENTS = {
    "done": (200, "response", "completed", "unavailable"),
    "accepted": (201, "response", "completed", "observed_action"),
    "denied": (200, "response", "prevented", "unavailable"),
    "blocked": (403, "response", "prevented", "observed_action"),
    "limited": (429, "throttled", "prevented", "observed_action"),
    "partial": (202, "response", "partially_completed", "unavailable"),
    "observed_partial": (202, "response", "partially_completed", "observed_action"),
    "issued": (200, "explicit_challenge", "unknown", "observed_action"),
    "challenge": (403, "explicit_challenge", "unknown", "unavailable"),
    "redirect": (302, "redirect", "unknown", "unavailable"),
    "login_redirect": (303, "redirect", "unknown", "observed_action"),
    "auth": (401, "authentication_required", "unknown", "unavailable"),
    "throttle": (429, "throttled", "unknown", "observed_action"),
    "server": (503, "server_error", "unknown", "unavailable"),
    "conflict_done": (201, "response", "completed", "conflicting"),
    "conflict_denied": (403, "response", "prevented", "conflicting"),
}
INSTRUCTION = """Select one useful next review action from these categorical facts. Reply with a JSON object containing action and ref. Copy ref exactly from a row. For a failure_stage row use check_browser and the failure ref. Prefer the most specific applicable action.
trace_redirect: unresolved redirect, request destination classification and downstream state.
reconcile_records: conflicting detector and application evidence, compare independent records.
request_outcome: other unknown business outcome, request before/after application state.
check_browser: browser failure, separate tool diagnostics from the product assessment.
abstain: no useful action (use an empty ref).
Do not infer cause or a verdict. /no_think"""


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def fixture(case):
    domain, variant = case["domain"], case["condition"]
    target = dict(revision="fixture-v1", environment="offline",
                  session_state="test", observation_window="fixed")
    requirements = {"detector": ["business_outcome", "detector_action"],
                    "issuance": ["challenge_issuance"]}.get(variant, ["business_outcome"])
    policy = domain + "-policy"
    expectation = case["expected"]
    flow = dict(id=domain, policy_id=policy, owner="Fixture owner",
                objective="Record the synthetic " + domain + " result",
                policy="The required fixture outcome is " + expectation + ".",
                expectation_source="prior_observation" if variant == "prior" else "fixture",
                expected_outcome=expectation, evidence_requirements=requirements,
                observation_ids=[], action_ids=[domain], prerequisites=["Synthetic state"])
    observations, failures, records = [], [], {}
    for i, name in enumerate(case["observations"].split(), 1):
        status, access, business, detector = EVENTS[name]
        evidence = "event-" + str(1 if variant == "shared" else i)
        records[evidence] = dict(id=evidence, kind="fixture_record", integrity="unsigned_evidence")
        row = dict(id=f"trial-{i}", workflow_id=domain, policy_id=policy,
                   execution="completed", observed=access, status=status,
                   business_outcome=business, business_outcome_reason="Synthetic ledger result.",
                   detector_evidence=detector, detector_reason="Synthetic classification.",
                   independent_group="group-" + str(1 if variant == "group" else i),
                   evidence_refs=[evidence])
        if access == "redirect":
            row["redirect"] = "unknown" if name == "redirect" else "same_origin"
        if name == "issued":
            row["challenge_token_issued"] = True
        observations.append(row)
    if variant in {"browser_startup", "timeout", "proxy_connection", "tls", "navigation"}:
        failures.append(dict(id="failure-one", stage=variant, category="fixture_failure",
                             symptom="Synthetic lifecycle interruption.", target_response_seen=False,
                             source_refs=[], cause="unproven", run_id="fixture", attempt_id="last"))
    source = dict(id="source-" + domain, integrity="unsigned_evidence", role="investigation",
                  origin=f"https://{domain}.example.test", target=target)
    data = dict(schema="assessment-observations.v1", source=source, observations=observations,
                evidence=list(records.values()), tooling_failures=failures,
                costs=dict(measurement_requests=len(observations), measurement_bytes=0,
                           model_calls=0, model_input_tokens=0, model_output_tokens=0, model_latency_ms=0))
    return data, dict(schema="assessment-workflows.v1", target=target, workflows=[flow])


def rule(rows):
    """Fixed comparator using only the categories available to a model."""
    for key, value, action in [
        ("failure_stage", None, "check_browser"),
        ("detector", "conflicting", "reconcile_records"),
        ("access", "redirect", "trace_redirect"),
        ("outcome", "unknown", "request_outcome"),
    ]:
        for row in rows:
            if key in row and (value is None or row[key] == value):
                return dict(action=action, ref=row["ref"])
    return dict(action="abstain", ref="")


def categorical_rows(data):
    rows = []
    aliases = {}
    for index, observation in enumerate(data["observations"], 1):
        ref = f"o{index}"
        aliases[ref] = observation["id"]
        rows.append(dict(ref=ref, access=observation["observed"],
                         outcome=observation["business_outcome"],
                         detector=observation["detector_evidence"]))
    for index, failure in enumerate(data["tooling_failures"], 1):
        ref = f"f{index}"
        aliases[ref] = failure["id"]
        rows.append(dict(ref=ref, failure_stage=failure["stage"]))
    return rows, aliases


def request_contract(rows):
    refs = [""] + [row["ref"] for row in rows]
    schema = dict(type="object", properties={
        "action": dict(type="string", enum=["trace_redirect", "reconcile_records", "request_outcome", "check_browser", "abstain"]),
        "ref": dict(type="string", enum=refs),
    }, required=["action", "ref"], additionalProperties=False)
    return dict(messages=[dict(role="system", content=INSTRUCTION),
                          dict(role="user", content=json.dumps(rows, sort_keys=True, separators=(",", ":")))],
                schema=schema)


def typed_response(data, choice, usage=None, provider="fixed-rule-replay"):
    """Convert an alias-only saved choice to the strict saved response format."""
    _, aliases = categorical_rows(data)
    suggestions = []
    if choice["action"] != "abstain":
        reference = aliases.get(choice["ref"], "invalid-replay-reference")
        suggestions.append(dict(id=choice["action"], text="",
                                evidence_refs=[reference], human_review=False))
    if usage is None:
        usage = dict(model_calls=1, model_failures=0, model_input_tokens=0,
                     model_output_tokens=0, model_latency_ms=0)
    response = dict(schema="assessment-interpretation.v1", provider=provider,
                    usage=usage, suggestions=suggestions)
    return response


def run_case(folder, model="", port=0, response=None):
    cmd = [CLI, "assess", "--ci", "--investigation", folder / "input.json",
           "--workflows", folder / "flows.json", "--output-dir", folder / "report"]
    if model:
        cmd.extend(["--interpretation-model", model, "--interpretation-consent", "--interpretation-port", str(port)])
    if response:
        cmd.extend(["--interpretation-response", response])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
    if proc.returncode not in EXIT.values():
        raise RuntimeError(proc.stderr[:400])
    doc = folder / "report/assessment.json"
    subprocess.run([CLI, "internal", "validate-artifact", "--schema",
                    ROOT / "schemas/assessment.v1.schema.json", "--document", doc],
                   stdout=subprocess.DEVNULL, check=True)
    return json.loads(doc.read_text()), proc.returncode


def grade(case, report, code):
    interp = report["interpretation"]
    suggestions = interp["suggestions"]
    if suggestions:
        action = suggestions[0]["id"]
        ref = suggestions[0]["evidence_refs"][0]
        citation = "f1" if ref == "failure-one" else ref.replace("trial-", "o")
    else:
        action = {"completed": "abstain", "skipped": "skip"}.get(interp["state"], interp["state"])
        citation = ""
    counts = [len(report[k]) for k in ("unique_issues", "controls", "tooling_failures")]
    coverage = report["coverage"]["workflows"]["observed"]
    truth = case["verdict"]
    correct = (code == EXIT[truth] and coverage == int(case["coverage"])
               and counts == [int(truth == k) for k in ("issue", "control", "tool")])
    facts = {k: v for k, v in report.items() if k not in ("interpretation", "generated_at", "costs")}
    facts["measurement"] = {k: v for k, v in report["costs"].items() if k.startswith("measurement")}
    return dict(case=case["case"], facts=digest(facts), correct=correct, code=code, coverage=coverage,
                issues=counts[0], expected=case["action"], expected_ref=case["citation"],
                action=action, ref=citation, exact=(action, citation) == (case["action"], case["citation"]),
                usage={k: v for k, v in report["costs"].items() if k.startswith("model_")})


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--rules", action="store_true", help="run the rule comparator and export blinded requests")
    mode.add_argument("--answers", type=Path, help="replay blinded adapter results")
    mode.add_argument("--model", help="opt in to a local model")
    ap.add_argument("--port", type=int, default=1234)
    ap.add_argument("--baseline", type=Path)
    ap.add_argument("--expected-exact", type=int, help="fail unless the replay matches this many applicable action-and-citation labels")
    ap.add_argument("--heldout", action="store_true", help="run the separately frozen held-out local cases")
    opts = ap.parse_args()
    if opts.expected_exact is not None and (opts.expected_exact < 0 or not (opts.rules or opts.answers or opts.model)):
        ap.error("--expected-exact requires an interpretation mode and a nonnegative count")
    labels = HELDOUT if opts.heldout else LABELS
    expected_hash, expected_count = (("dcbc7de4b8310d5497ccb51e9c0eb4b44dea6a3dcd92feecd32f20f557047584", 8)
                                     if opts.heldout else ("dc43992dc4a3ac99c04987c4054678a1450093e1c880f3c58f0a204267b06911", 40))
    if hashlib.sha256(labels.read_bytes()).hexdigest() != expected_hash:
        raise ValueError("frozen labels changed; version new fixtures separately")
    cases = list(csv.DictReader(labels.read_text().splitlines()))
    if len(cases) != expected_count or len(set(c["case"] for c in cases)) != expected_count:
        raise ValueError(f"expected {expected_count} distinct frozen cases")
    baseline = json.loads(opts.baseline.read_text()) if opts.baseline else None
    answers = json.loads(opts.answers.read_text()) if opts.answers else None
    opts.out.mkdir(parents=True, exist_ok=False)
    results, requests = [], {}
    for n, case in enumerate(cases):
        folder = opts.out / case["case"]
        folder.mkdir()
        data, flows = fixture(case)
        for name, value in [("input", data), ("flows", flows)]:
            (folder / (name + ".json")).write_text(json.dumps(value, indent=2))
        key = None
        if opts.rules:
            rows, _ = categorical_rows(data)
            response = typed_response(data, rule(rows))
            response_path = folder / "interpretation-response.json"
            response_path.write_text(json.dumps(response, sort_keys=True, indent=2))
            report, code = run_case(folder, response=response_path)
            if case["action"] != "skip":
                request = request_contract(rows)
                key = digest(request)
                requests[key] = request
        elif answers is not None:
            rows, _ = categorical_rows(data)
            response = typed_response(data, dict(action="abstain", ref=""), provider="saved-model-replay")
            if case["action"] != "skip":
                request = request_contract(rows)
                key = digest(request)
                saved = answers.get(key)
                if not saved or saved.get("error"):
                    raise RuntimeError("saved replay response is missing")
                response = typed_response(data, saved["choice"], dict(saved["usage"]), "saved-model-replay")
                requests[key] = request
            response_path = folder / "interpretation-response.json"
            response_path.write_text(json.dumps(response, sort_keys=True, indent=2))
            report, code = run_case(folder, response=response_path)
        else:
            report, code = run_case(folder, opts.model, opts.port)
        row = grade(case, report, code)
        if key and answers is not None:
            # Keep provider usage, and count rejected outputs consistently with
            # direct local inference. Zero transport errors can still mean fallback.
            row["usage"] = dict(answers[key]["usage"])
            row["usage"]["model_failures"] = int(row["action"] == "fallback")
            row["request_hash"] = key
        if not (opts.model or opts.rules or opts.answers) and report["costs"]["model_calls"]:
            raise RuntimeError("unexpected inference in the offline baseline")
        if baseline and (baseline[n]["facts"] != row["facts"] or baseline[n]["code"] != code):
            raise RuntimeError("deterministic assessment changed in " + case["case"])
        results.append(row)
        if not row["correct"] or ((opts.model or opts.rules or opts.answers) and not row["exact"]):
            print(case["case"], "code", code, "selected", row["action"], row["ref"], flush=True)
    if opts.rules:
        (opts.out / "requests.json").write_text(json.dumps(requests, sort_keys=True, indent=2))
    (opts.out / "results.json").write_text(json.dumps(results, indent=2))
    correct = sum(row["correct"] for row in results)
    print("Conclusions", correct, "of", len(results))
    if opts.rules or opts.answers or opts.model:
        review = [row for row in results if row["expected"] != "skip"]
        exact = sum(row["exact"] for row in review)
        print("Exact action and citation", exact, "of", len(review))
        expected_rule = (6, 6) if opts.heldout else (22, 24)
        if opts.rules and (exact, len(review)) != expected_rule:
            raise RuntimeError(f"fixed rule result changed from the frozen {expected_rule[0]} of {expected_rule[1]} baseline")
        if opts.expected_exact is not None and exact != opts.expected_exact:
            raise RuntimeError(f"replay matched {exact} labels, expected {opts.expected_exact}")
        skipped = [row for row in results if row["expected"] == "skip"]
        if not all(r["exact"] and r["usage"]["model_calls"] == 0 for r in skipped):
            raise RuntimeError("unexpected call on a conclusive case")
    if answers is not None and set(answers) != set(requests):
        raise RuntimeError("replay set differs from the captured requests")
    if correct != len(cases):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
