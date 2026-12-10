"""Validation helpers that preserve BotRange failure semantics."""

from .adapter_pb2 import Declaration, EvaluateRequest, Verdict

CLASSIFICATIONS = {"human", "automation", "unknown"}
IDENTITIES = {"not_presented", "verified", "invalid", "unresolved"}
ACTIONS = {"allow", "monitor", "challenge", "throttle", "block", "unknown"}
STATES = {"observed", "unavailable", "not_applicable", "skipped", "adapter_error", "target_error", "invalid_run"}


def validate_declaration(value: Declaration) -> None:
    if value.schema != "detector.v1" or not value.name or not value.version:
        raise ValueError("declaration requires detector.v1, name, and version")
    if not value.evidence_planes or not value.applicable_runtimes or not value.applicable_oat:
        raise ValueError("declaration must state evidence planes, runtimes, and OAT applicability")
    if any(runtime not in {"R0", "R1", "R2", "R3"} for runtime in value.applicable_runtimes):
        raise ValueError("declaration contains an unsupported runtime")


def validate_request(value: EvaluateRequest) -> None:
    if value.schema != "adapter-request.v1" or not value.cell_id or not value.runtime or not value.oat:
        raise ValueError("request requires adapter-request.v1, cell ID, runtime, and OAT")
    if any(len(oat) != 7 or not oat.startswith("OAT-") for oat in value.oat):
        raise ValueError("request contains an invalid OAT ID")


def validate_verdict(value: Verdict, cell_id: str) -> None:
    if value.schema != "verdict.v1" or value.cell_id != cell_id:
        raise ValueError("verdict schema or cell binding is invalid")
    if value.classification not in CLASSIFICATIONS or value.identity not in IDENTITIES or value.action not in ACTIONS or value.state not in STATES:
        raise ValueError("verdict vocabulary is invalid")
    if value.state != "observed" and not value.reason:
        raise ValueError("non-observed verdict requires an explicit reason")
    if value.state != "observed" and (value.classification != "unknown" or value.action != "unknown"):
        raise ValueError("non-observed verdict cannot fabricate classification or action")
