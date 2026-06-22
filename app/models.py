from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, Field


# ── OpenAI-compatible request schema ─────────────────────────────────────────

class ChatMessage(BaseModel):
    role: str
    content: Union[str, List[Dict[str, Any]]]
    name: Optional[str] = None


class ChatCompletionRequest(BaseModel):
    model: str = "gpt-4o"
    messages: List[ChatMessage]
    temperature: Optional[float] = None
    max_tokens: Optional[int] = None
    stream: Optional[bool] = False
    top_p: Optional[float] = None
    frequency_penalty: Optional[float] = None
    presence_penalty: Optional[float] = None
    stop: Optional[Union[str, List[str]]] = None
    user: Optional[str] = None
    extra: Dict[str, Any] = Field(default_factory=dict)

    model_config = {"extra": "allow"}


# ── Detection / redaction types ───────────────────────────────────────────────

class EntitySeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionSource(str, Enum):
    REGEX = "regex"
    PRESIDIO = "presidio"
    HEURISTIC = "heuristic"


class DetectedEntity(BaseModel):
    entity_type: str                    # e.g. "CREDIT_CARD", "API_KEY"
    text: str                           # the matched text (raw)
    masked_text: str                    # safe-to-log version
    start: int
    end: int
    score: float                        # 0-1 confidence
    severity: EntitySeverity
    source: DetectionSource
    field_path: str = ""                # e.g. "messages[0].content"


class ScanResult(BaseModel):
    original_text: str
    cleaned_text: str
    entities: List[DetectedEntity] = Field(default_factory=list)
    was_modified: bool = False
    was_blocked: bool = False
    block_reason: Optional[str] = None
    risk_score: int = 0                 # composite 0-∞ (display capped at 100)
    scan_duration_ms: float = 0.0


# ── Audit log ─────────────────────────────────────────────────────────────────

class AuditEntry(BaseModel):
    id: Optional[int] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    request_id: str
    source_ip: str
    user_agent: str
    target_model: str
    entity_count: int
    entity_types: List[str]
    risk_score: int
    was_blocked: bool
    block_reason: Optional[str] = None
    redaction_count: int
    scan_duration_ms: float
    payload_bytes: int


# ── API response types ────────────────────────────────────────────────────────

class StatsResponse(BaseModel):
    total_requests: int
    total_blocked: int
    total_redacted: int
    total_entities_caught: int
    avg_risk_score: float
    entity_type_breakdown: Dict[str, int]
    requests_last_hour: int
    uptime_seconds: float


class ScanTestRequest(BaseModel):
    text: str = Field(..., max_length=50_000)


class ScanTestResponse(BaseModel):
    original: str
    redacted: str
    entities: List[DetectedEntity]
    risk_score: int
    was_blocked: bool
    scan_duration_ms: float


class GatewayError(BaseModel):
    error: str
    code: str
    blocked: bool = False
    entities_detected: List[str] = Field(default_factory=list)
