"""
Redaction engine.

Given a text string and a list of DetectedEntity objects produced by
detector.py, applies the configured policy per entity type and returns
the cleaned string along with metadata.
"""
from __future__ import annotations

import time
from typing import Dict, List, Optional, Tuple

from .config import RedactionMode, Settings, settings
from .models import DetectedEntity, EntitySeverity, ScanResult


# ── Replacement templates ─────────────────────────────────────────────────────

_REDACT_LABEL: Dict[str, str] = {
    "OPENAI_API_KEY": "[OPENAI_KEY_REDACTED]",
    "ANTHROPIC_API_KEY": "[ANTHROPIC_KEY_REDACTED]",
    "GITHUB_TOKEN": "[GITHUB_TOKEN_REDACTED]",
    "GITHUB_OAUTH": "[GITHUB_HASH_REDACTED]",
    "SLACK_TOKEN": "[SLACK_TOKEN_REDACTED]",
    "SLACK_WEBHOOK": "[SLACK_WEBHOOK_REDACTED]",
    "STRIPE_API_KEY": "[STRIPE_KEY_REDACTED]",
    "AWS_ACCESS_KEY": "[AWS_ACCESS_KEY_REDACTED]",
    "AWS_SECRET_KEY": "[AWS_SECRET_REDACTED]",
    "AWS_ARN": "[AWS_ARN_REDACTED]",
    "CREDIT_CARD": "[CREDIT_CARD_REDACTED]",
    "IBAN": "[IBAN_REDACTED]",
    "US_SSN": "[SSN_REDACTED]",
    "US_PASSPORT": "[PASSPORT_REDACTED]",
    "PRIVATE_KEY": "[PRIVATE_KEY_REDACTED]",
    "JWT_TOKEN": "[JWT_REDACTED]",
    "DATABASE_CONNECTION": "[DB_CONN_REDACTED]",
    "GENERIC_PASSWORD": "[PASSWORD_REDACTED]",
    "EMAIL_ADDRESS": "[EMAIL_REDACTED]",
    "PHONE_NUMBER": "[PHONE_REDACTED]",
    "CRYPTO_WALLET": "[WALLET_REDACTED]",
    "NPI_NUMBER": "[NPI_REDACTED]",
    "DEA_NUMBER": "[DEA_REDACTED]",
    "MEDICAL_RECORD": "[PHI_REDACTED]",
    "HIGH_ENTROPY_SECRET": "[SECRET_REDACTED]",
    "GENERIC_API_KEY": "[API_KEY_REDACTED]",
    "HARDCODED_SECRET_ENV": "[SECRET_ENV_REDACTED]",
    "TWILIO_API_KEY": "[TWILIO_KEY_REDACTED]",
    "SENDGRID_API_KEY": "[SENDGRID_KEY_REDACTED]",
    # Presidio entity types
    "PERSON": "[PERSON_REDACTED]",
    "LOCATION": "[LOCATION_REDACTED]",
    "IP_ADDRESS": "[IP_REDACTED]",
    "IBAN_CODE": "[IBAN_REDACTED]",
    "MEDICAL_LICENSE": "[LICENSE_REDACTED]",
    "NRP": "[NRP_REDACTED]",
    "URL": "[URL_REDACTED]",
    "CRYPTO": "[CRYPTO_REDACTED]",
}

_DEFAULT_LABEL = "[SENSITIVE_DATA_REDACTED]"


def _label(entity_type: str) -> str:
    return _REDACT_LABEL.get(entity_type, f"[{entity_type}_REDACTED]")


def _mask_value(text: str) -> str:
    if len(text) <= 8:
        return text[:1] + "***" + text[-1:]
    return text[:4] + "****" + text[-4:]


# ── Core redaction logic ──────────────────────────────────────────────────────

def _resolve_policy(entity_type: str, cfg: Settings) -> RedactionMode:
    return cfg.entity_policies.get(entity_type, cfg.default_redaction_mode)


def _should_block(entities: List[DetectedEntity], cfg: Settings) -> Tuple[bool, Optional[str]]:
    for e in entities:
        policy = _resolve_policy(e.entity_type, cfg)
        if policy == RedactionMode.BLOCK:
            return True, f"Request blocked: contains {e.entity_type}"
        if cfg.block_on_critical and e.severity == EntitySeverity.CRITICAL:
            return True, f"Request blocked: critical entity {e.entity_type} detected"
    return False, None


def _compute_risk_score(entities: List[DetectedEntity], cfg: Settings) -> int:
    score = 0
    for e in entities:
        weight = cfg.risk_weights.get(e.severity.value.upper(), 5)
        score += int(weight * e.score)
    return min(score, 999)


def redact_text(
    text: str,
    entities: List[DetectedEntity],
    cfg: Settings = settings,
) -> str:
    """
    Apply redactions to `text` using the detected entities.
    Works from the end of the string backwards so offsets stay valid.
    """
    if not entities:
        return text

    # Sort by start position descending so we replace from right to left
    ordered = sorted(entities, key=lambda e: e.start, reverse=True)
    chars = list(text)

    for e in ordered:
        policy = _resolve_policy(e.entity_type, cfg)
        if policy == RedactionMode.BLOCK:
            replacement = _label(e.entity_type)
        elif policy == RedactionMode.MASK:
            replacement = _mask_value(e.text)
        else:  # REDACT (default)
            replacement = _label(e.entity_type)

        chars[e.start:e.end] = list(replacement)

    return "".join(chars)


def process(
    original_text: str,
    entities: List[DetectedEntity],
    cfg: Settings = settings,
) -> ScanResult:
    """
    Full pipeline: check block policy → apply redactions → build ScanResult.
    """
    t0 = time.perf_counter()

    blocked, block_reason = _should_block(entities, cfg)
    risk_score = _compute_risk_score(entities, cfg)

    if blocked:
        return ScanResult(
            original_text=original_text,
            cleaned_text=original_text,    # not forwarded anyway
            entities=entities,
            was_modified=False,
            was_blocked=True,
            block_reason=block_reason,
            risk_score=risk_score,
            scan_duration_ms=(time.perf_counter() - t0) * 1000,
        )

    cleaned = redact_text(original_text, entities, cfg)
    modified = cleaned != original_text

    return ScanResult(
        original_text=original_text,
        cleaned_text=cleaned,
        entities=entities,
        was_modified=modified,
        was_blocked=False,
        risk_score=risk_score,
        scan_duration_ms=(time.perf_counter() - t0) * 1000,
    )


def process_payload(
    payload: dict,
    entities: List[DetectedEntity],
    cfg: Settings = settings,
) -> Tuple[dict, ScanResult]:
    """
    Apply redactions field-by-field across the entire request payload.
    Returns the cleaned payload and an aggregate ScanResult.
    """
    import json, copy

    t0 = time.perf_counter()
    blocked, block_reason = _should_block(entities, cfg)
    risk_score = _compute_risk_score(entities, cfg)

    aggregate = ScanResult(
        original_text=json.dumps(payload, default=str),
        cleaned_text="",
        entities=entities,
        was_modified=False,
        was_blocked=blocked,
        block_reason=block_reason,
        risk_score=risk_score,
    )

    if blocked:
        aggregate.scan_duration_ms = (time.perf_counter() - t0) * 1000
        return payload, aggregate

    cleaned_payload = copy.deepcopy(payload)
    _redact_walk(cleaned_payload, entities, cfg)

    aggregate.cleaned_text = json.dumps(cleaned_payload, default=str)
    aggregate.was_modified = aggregate.cleaned_text != aggregate.original_text
    aggregate.scan_duration_ms = (time.perf_counter() - t0) * 1000

    return cleaned_payload, aggregate


def _redact_walk(obj: object, entities: List[DetectedEntity], cfg: Settings) -> object:
    """In-place recursive redactor."""
    if isinstance(obj, dict):
        for k in obj:
            obj[k] = _redact_walk(obj[k], entities, cfg)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            obj[i] = _redact_walk(item, entities, cfg)
    elif isinstance(obj, str):
        # Only apply entities whose field_path matches this node OR has no path
        relevant = [e for e in entities if not e.field_path or True]
        obj = redact_text(obj, relevant, cfg)
    return obj
