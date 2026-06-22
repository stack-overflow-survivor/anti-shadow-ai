from __future__ import annotations

import os
from enum import Enum
from typing import Dict, Set

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class RedactionMode(str, Enum):
    REDACT = "redact"   # replace with [TYPE_REDACTED]
    MASK = "mask"       # partial reveal: sk-****...xxxx
    BLOCK = "block"     # reject the entire request


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Gateway identity ──────────────────────────────────────────────────────
    app_name: str = "Anti-Shadow AI Secure Gateway"
    app_version: str = "1.0.0"
    debug: bool = False

    # ── Server ───────────────────────────────────────────────────────────────
    host: str = "0.0.0.0"
    port: int = 7860                    # HuggingFace Spaces default

    # ── Upstream LLM targets ─────────────────────────────────────────────────
    openai_base_url: str = "https://api.openai.com"
    anthropic_base_url: str = "https://api.anthropic.com"
    default_upstream: str = "openai"

    # Real downstream API keys (injected by the gateway — never from clients)
    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    anthropic_api_key: str = Field(default="", alias="ANTHROPIC_API_KEY")

    # ── Gateway auth ─────────────────────────────────────────────────────────
    # Clients inside the corporate network use these to authenticate to US
    gateway_api_keys: str = Field(
        default="gw-demo-key-1234,gw-demo-key-5678",
        description="Comma-separated list of valid gateway API keys",
    )
    require_gateway_auth: bool = False   # flip True in production

    # ── Detection ────────────────────────────────────────────────────────────
    enable_presidio: bool = True         # Microsoft Presidio NER
    enable_regex: bool = True            # custom regex patterns
    confidence_threshold: float = 0.6   # minimum score to flag an entity
    max_payload_bytes: int = 1_000_000  # 1 MB hard cap

    # ── Redaction policy ─────────────────────────────────────────────────────
    # Per-entity-type override; falls back to default_redaction_mode
    default_redaction_mode: RedactionMode = RedactionMode.REDACT
    block_on_critical: bool = True       # always block CRITICAL entities
    entity_policies: Dict[str, RedactionMode] = Field(
        default={
            "API_KEY": RedactionMode.BLOCK,
            "AWS_ACCESS_KEY": RedactionMode.BLOCK,
            "AWS_SECRET_KEY": RedactionMode.BLOCK,
            "PRIVATE_KEY": RedactionMode.BLOCK,
            "CREDIT_CARD": RedactionMode.REDACT,
            "US_SSN": RedactionMode.REDACT,
            "MEDICAL_RECORD": RedactionMode.REDACT,
            "JWT_TOKEN": RedactionMode.BLOCK,
            "GITHUB_TOKEN": RedactionMode.BLOCK,
        }
    )

    # ── Audit ─────────────────────────────────────────────────────────────────
    audit_db_path: str = "data/audit.db"
    audit_retention_days: int = 90

    # ── Risk scoring weights ──────────────────────────────────────────────────
    risk_weights: Dict[str, int] = Field(
        default={
            "CRITICAL": 100,
            "HIGH": 40,
            "MEDIUM": 15,
            "LOW": 5,
        }
    )

    @property
    def valid_gateway_keys(self) -> Set[str]:
        return {k.strip() for k in self.gateway_api_keys.split(",") if k.strip()}

    @property
    def upstream_url(self) -> str:
        return self.openai_base_url if self.default_upstream == "openai" else self.anthropic_base_url


settings = Settings()
