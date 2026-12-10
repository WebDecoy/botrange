"""Version 1 BotRange gRPC adapter contract."""

from .adapter_pb2 import Declaration, DeclarationRequest, EvaluateRequest, Observation, Verdict
from .adapter_pb2_grpc import DetectorAdapterServicer, DetectorAdapterStub, add_DetectorAdapterServicer_to_server
from .sdk import validate_declaration, validate_request, validate_verdict

__all__ = [
    "Declaration",
    "DeclarationRequest",
    "EvaluateRequest",
    "Observation",
    "Verdict",
    "DetectorAdapterServicer",
    "DetectorAdapterStub",
    "add_DetectorAdapterServicer_to_server",
    "validate_declaration",
    "validate_request",
    "validate_verdict",
]
