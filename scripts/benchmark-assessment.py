"""Run the frozen synthetic benchmark. By default only the offline CLI runs."""
import argparse
import csv
import hashlib
import json
import subprocess
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LABELS = ROOT / "testdata/assessment/benchmark-v1.csv"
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


@contextmanager
def replay(answers):
    """Capture the real CLI request and apply its normal validation to a saved choice."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            request = dict(messages=body["messages"], schema=body["response_format"]["json_schema"]["schema"])
            seen.append(request)
            choice = rule(json.loads(request["messages"][1]["content"]))
            if answers is not None:
                saved = answers.get(digest(request))
                if not saved or saved.get("error"):
                    self.send_error(503)
                    return
                choice = saved["choice"]
            payload = dict(choices=[dict(message=dict(content=json.dumps(choice)), finish_reason="stop")])
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(payload).encode())

    with HTTPServer(("127.0.0.1", 0), Handler) as srv:
        thread = threading.Thread(target=srv.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield srv.server_port, seen
        finally:
            srv.shutdown()
            thread.join()


def run_case(folder, model, port):
    cmd = [CLI, "assess", "--ci", "--investigation", folder / "input.json",
           "--workflows", folder / "flows.json", "--output-dir", folder / "report"]
    if model:
        cmd.extend(["--interpretation-model", model, "--interpretation-port", str(port)])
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
    opts = ap.parse_args()
    if hashlib.sha256(LABELS.read_bytes()).hexdigest() != "dc43992dc4a3ac99c04987c4054678a1450093e1c880f3c58f0a204267b06911":
        raise ValueError("benchmark-v1 labels changed, version new fixtures separately")
    cases = list(csv.DictReader(LABELS.read_text().splitlines()))
    if len(cases) != 40 or len(set(c["case"] for c in cases)) != 40:
        raise ValueError("expected 40 distinct frozen cases")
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
        if opts.rules or answers is not None:
            with replay(answers) as (port, seen):
                report, code = run_case(folder, "replay", port)
            if len(seen) > 1:
                raise RuntimeError("multiple calls for one case")
            if seen:
                key = digest(seen[0])
                requests[key] = seen[0]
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
        print("Exact action and citation", sum(row["exact"] for row in review), "of", len(review))
        skipped = [row for row in results if row["expected"] == "skip"]
        if not all(r["exact"] and r["usage"]["model_calls"] == 0 for r in skipped):
            raise RuntimeError("unexpected call on a conclusive case")
    if answers is not None and set(answers) != set(requests):
        raise RuntimeError("replay set differs from the captured requests")
    if correct != len(cases):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
