import datetime

from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class DeclarationRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class Declaration(_message.Message):
    __slots__ = ("schema", "name", "version", "evidence_planes", "applicable_runtimes", "applicable_oat", "supports_async", "verdict_window_seconds")
    SCHEMA_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    EVIDENCE_PLANES_FIELD_NUMBER: _ClassVar[int]
    APPLICABLE_RUNTIMES_FIELD_NUMBER: _ClassVar[int]
    APPLICABLE_OAT_FIELD_NUMBER: _ClassVar[int]
    SUPPORTS_ASYNC_FIELD_NUMBER: _ClassVar[int]
    VERDICT_WINDOW_SECONDS_FIELD_NUMBER: _ClassVar[int]
    schema: str
    name: str
    version: str
    evidence_planes: _containers.RepeatedScalarFieldContainer[str]
    applicable_runtimes: _containers.RepeatedScalarFieldContainer[str]
    applicable_oat: _containers.RepeatedScalarFieldContainer[str]
    supports_async: bool
    verdict_window_seconds: int
    def __init__(self, schema: _Optional[str] = ..., name: _Optional[str] = ..., version: _Optional[str] = ..., evidence_planes: _Optional[_Iterable[str]] = ..., applicable_runtimes: _Optional[_Iterable[str]] = ..., applicable_oat: _Optional[_Iterable[str]] = ..., supports_async: _Optional[bool] = ..., verdict_window_seconds: _Optional[int] = ...) -> None: ...

class EvaluateRequest(_message.Message):
    __slots__ = ("schema", "cell_id", "runtime", "oat", "observations")
    SCHEMA_FIELD_NUMBER: _ClassVar[int]
    CELL_ID_FIELD_NUMBER: _ClassVar[int]
    RUNTIME_FIELD_NUMBER: _ClassVar[int]
    OAT_FIELD_NUMBER: _ClassVar[int]
    OBSERVATIONS_FIELD_NUMBER: _ClassVar[int]
    schema: str
    cell_id: str
    runtime: str
    oat: _containers.RepeatedScalarFieldContainer[str]
    observations: _containers.RepeatedCompositeFieldContainer[Observation]
    def __init__(self, schema: _Optional[str] = ..., cell_id: _Optional[str] = ..., runtime: _Optional[str] = ..., oat: _Optional[_Iterable[str]] = ..., observations: _Optional[_Iterable[_Union[Observation, _Mapping]]] = ...) -> None: ...

class Observation(_message.Message):
    __slots__ = ("sequence", "response_status", "response_headers", "observed_at")
    class ResponseHeadersEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    SEQUENCE_FIELD_NUMBER: _ClassVar[int]
    RESPONSE_STATUS_FIELD_NUMBER: _ClassVar[int]
    RESPONSE_HEADERS_FIELD_NUMBER: _ClassVar[int]
    OBSERVED_AT_FIELD_NUMBER: _ClassVar[int]
    sequence: int
    response_status: int
    response_headers: _containers.ScalarMap[str, str]
    observed_at: _timestamp_pb2.Timestamp
    def __init__(self, sequence: _Optional[int] = ..., response_status: _Optional[int] = ..., response_headers: _Optional[_Mapping[str, str]] = ..., observed_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class Verdict(_message.Message):
    __slots__ = ("schema", "cell_id", "classification", "identity", "action", "state", "reason", "observed_at")
    SCHEMA_FIELD_NUMBER: _ClassVar[int]
    CELL_ID_FIELD_NUMBER: _ClassVar[int]
    CLASSIFICATION_FIELD_NUMBER: _ClassVar[int]
    IDENTITY_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    OBSERVED_AT_FIELD_NUMBER: _ClassVar[int]
    schema: str
    cell_id: str
    classification: str
    identity: str
    action: str
    state: str
    reason: str
    observed_at: _timestamp_pb2.Timestamp
    def __init__(self, schema: _Optional[str] = ..., cell_id: _Optional[str] = ..., classification: _Optional[str] = ..., identity: _Optional[str] = ..., action: _Optional[str] = ..., state: _Optional[str] = ..., reason: _Optional[str] = ..., observed_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...
