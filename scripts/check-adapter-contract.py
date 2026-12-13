#!/usr/bin/env python3
"""Validate frozen offline adapter fixtures without contacting an adapter."""
import json
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parents[1]
cases = json.loads((root / "sdk/conformance/cases.json").read_text(encoding="utf-8"))
expected = json.loads((root / "sdk/conformance/expected-results.json").read_text(encoding="utf-8"))
if cases.get("schema") != "adapter-conformance.v1" or expected.get("schema") != "adapter-conformance-expected.v1":
    sys.exit("unsupported adapter conformance fixture schema")
declaration = cases.get("declaration", {})
if declaration.get("schema") != "detector.v1" or declaration.get("supports_async") is not False or declaration.get("verdict_window_seconds") != 0:
    sys.exit("invalid bounded adapter declaration")
if "R3" in declaration.get("applicable_runtimes", []) or not set(declaration.get("applicable_runtimes", [])).issubset({"R0", "R1", "R2"}):
    sys.exit("fixture declaration does not preserve the unsupported runtime case")
fixture_cases = cases.get("cases", [])
if len(fixture_cases) != 3 or len({item.get("name") for item in fixture_cases}) != 3:
    sys.exit("expected three distinct adapter conformance cases")
allowed_states = {"observed", "not_applicable", "unavailable", "adapter_error"}
for item in fixture_cases:
    request, verdict = item.get("request", {}), item.get("verdict", {})
    if request.get("schema") != "adapter-request.v1" or not re.fullmatch(r"[a-z][a-z0-9_-]{0,127}", request.get("cell_id", "")):
        sys.exit("invalid conformance request identity")
    if request.get("runtime") not in {"R0", "R1", "R2", "R3"} or not isinstance(request.get("status"), int):
        sys.exit("invalid conformance request category")
    if verdict.get("schema") != "verdict.v1" or verdict.get("state") not in allowed_states:
        sys.exit("invalid conformance verdict category")
actual = [{"name": item["name"], "state": item["verdict"]["state"]} for item in fixture_cases]
if actual != expected["cases"]:
    sys.exit("adapter contract fixtures do not match frozen expected output")
if expected.get("evidence_class") != "synthetic" or expected.get("independent") is not False:
    sys.exit("first-party fixture evidence was mislabeled")
print(f"adapter_contract=verified cases={len(actual)} evidence=synthetic independent=false")
