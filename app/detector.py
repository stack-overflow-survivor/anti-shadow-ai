"""
Hybrid detection engine:
  Layer 1 — 30+ hand-crafted regex patterns (fast, zero-dep)
  Layer 2 — Microsoft Presidio NER (spaCy-backed, ML-quality)
  Layer 3 — Heuristic entropy scanner (catches high-entropy secrets the
             regex might miss, e.g. custom base64-encoded tokens)
"""
from __future__ import annotations

import hashlib
import math
import re
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from .models import DetectedEntity, DetectionSource, EntitySeverity

# ── Presidio (optional import) ────────────────────────────────────────────────
try:
    from presidio_analyzer import AnalyzerEngine, RecognizerResult
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    _PRESIDIO_AVAILABLE = True
except ImportError:
    _PRESIDIO_AVAILABLE = False


# ─────────────────────────────────────────────────────────────────────────────
#  Regex pattern catalogue
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class RegexPattern:
    name: str
    pattern: str
    severity: EntitySeverity
    score: float = 0.85
    flags: int = re.IGNORECASE


_PATTERNS: List[RegexPattern] = [
    # ── API Keys & Tokens ──────────────────────────────────────────────────
    RegexPattern(
        "OPENAI_API_KEY",
        r"sk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{20,}",
        EntitySeverity.CRITICAL,
        score=0.97,
    ),
    RegexPattern(
        "ANTHROPIC_API_KEY",
        r"sk-ant-api\d{2}-[A-Za-z0-9_\-]{40,}",
        EntitySeverity.CRITICAL,
        score=0.97,
    ),
    RegexPattern(
        "GITHUB_TOKEN",
        r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}",
        EntitySeverity.CRITICAL,
        score=0.97,
    ),
    RegexPattern(
        "GITHUB_OAUTH",
        r"[0-9a-f]{40}",
        EntitySeverity.HIGH,
        score=0.70,
    ),
    RegexPattern(
        "SLACK_TOKEN",
        r"xox[baprs]-(?:[0-9a-zA-Z]{10,48})",
        EntitySeverity.CRITICAL,
        score=0.95,
    ),
    RegexPattern(
        "SLACK_WEBHOOK",
        r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
        EntitySeverity.HIGH,
        score=0.97,
        flags=0,
    ),
    RegexPattern(
        "STRIPE_API_KEY",
        r"(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24,}",
        EntitySeverity.CRITICAL,
        score=0.97,
    ),
    RegexPattern(
        "TWILIO_API_KEY",
        r"SK[0-9a-fA-F]{32}",
        EntitySeverity.HIGH,
        score=0.85,
    ),
    RegexPattern(
        "SENDGRID_API_KEY",
        r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}",
        EntitySeverity.HIGH,
        score=0.95,
    ),
    RegexPattern(
        "GENERIC_API_KEY",
        r"""(?:api[_\-]?key|apikey|access[_\-]?key|secret[_\-]?key)\s*[=:\"']+\s*[\"']?[A-Za-z0-9_\-/+]{20,}""",
        EntitySeverity.HIGH,
        score=0.80,
    ),

    # ── AWS Credentials ────────────────────────────────────────────────────
    RegexPattern(
        "AWS_ACCESS_KEY",
        r"(?<![A-Z0-9])[A-Z0-9]{20}(?![A-Z0-9])",
        EntitySeverity.CRITICAL,
        score=0.75,
    ),
    RegexPattern(
        "AWS_SECRET_KEY",
        r"(?:aws[_\-]?secret|aws[_\-]?access[_\-]?key[_\-]?id)?\s*[=:\"']+\s*[A-Za-z0-9+/]{40}",
        EntitySeverity.CRITICAL,
        score=0.90,
    ),
    RegexPattern(
        "AWS_ARN",
        r"arn:aws:[a-z0-9\-]+:[a-z0-9\-]*:(?:[0-9]{12})?:[^\s\"']+",
        EntitySeverity.MEDIUM,
        score=0.90,
        flags=0,
    ),

    # ── Financial ──────────────────────────────────────────────────────────
    RegexPattern(
        "CREDIT_CARD",
        r"(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})",
        EntitySeverity.HIGH,
        score=0.90,
    ),
    RegexPattern(
        "IBAN",
        r"[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}(?:[A-Z0-9]?){0,16}",
        EntitySeverity.HIGH,
        score=0.85,
    ),
    RegexPattern(
        "ROUTING_NUMBER",
        r"\b(?:routing[_\- ]?(?:number|#|num))?\s*[0-9]{9}\b",
        EntitySeverity.MEDIUM,
        score=0.70,
    ),

    # ── Government / Identity ──────────────────────────────────────────────
    RegexPattern(
        "US_SSN",
        r"\b(?!000|666|9\d{2})\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b",
        EntitySeverity.CRITICAL,
        score=0.92,
    ),
    RegexPattern(
        "US_PASSPORT",
        r"\b[A-Z]\d{8}\b",
        EntitySeverity.HIGH,
        score=0.70,
    ),
    RegexPattern(
        "US_DRIVERS_LICENSE",
        r"\b[A-Z]\d{7}\b",
        EntitySeverity.MEDIUM,
        score=0.65,
    ),

    # ── Healthcare / PHI ──────────────────────────────────────────────────
    RegexPattern(
        "NPI_NUMBER",
        r"\b(?:NPI[:\s#]*)?\d{10}\b",
        EntitySeverity.HIGH,
        score=0.75,
    ),
    RegexPattern(
        "DEA_NUMBER",
        r"\b[A-Z]{2}\d{7}\b",
        EntitySeverity.HIGH,
        score=0.80,
    ),
    RegexPattern(
        "ICD_CODE",
        r"\b[A-TV-Z][0-9][0-9AB]\.?[0-9A-TV-Z]{0,4}\b",
        EntitySeverity.MEDIUM,
        score=0.70,
    ),

    # ── Cryptographic / Secrets ────────────────────────────────────────────
    RegexPattern(
        "PRIVATE_KEY",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        EntitySeverity.CRITICAL,
        score=0.99,
        flags=0,
    ),
    RegexPattern(
        "JWT_TOKEN",
        r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        EntitySeverity.CRITICAL,
        score=0.95,
    ),
    RegexPattern(
        "CRYPTO_WALLET",
        r"\b(?:0x[a-fA-F0-9]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b",
        EntitySeverity.HIGH,
        score=0.85,
    ),

    # ── Network / Infrastructure ───────────────────────────────────────────
    RegexPattern(
        "INTERNAL_IP",
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
        EntitySeverity.MEDIUM,
        score=0.85,
    ),
    RegexPattern(
        "DATABASE_CONNECTION",
        r"(?:postgres|postgresql|mysql|mongodb|redis|mssql|sqlite)://[^\s\"'<>]+",
        EntitySeverity.CRITICAL,
        score=0.95,
        flags=0,
    ),
    RegexPattern(
        "GENERIC_PASSWORD",
        r"""(?:password|passwd|pwd)\s*[=:\"']+\s*[\"']?[^\s\"']{6,}""",
        EntitySeverity.HIGH,
        score=0.80,
    ),

    # ── Email & PII ────────────────────────────────────────────────────────
    RegexPattern(
        "EMAIL_ADDRESS",
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
        EntitySeverity.LOW,
        score=0.90,
    ),
    RegexPattern(
        "PHONE_NUMBER",
        r"\b(?:\+?1[\s\-.]?)?\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}\b",
        EntitySeverity.MEDIUM,
        score=0.80,
    ),

    # ── Proprietary Code Markers ───────────────────────────────────────────
    RegexPattern(
        "INTERNAL_HOSTNAME",
        r"\b[a-z][a-z0-9\-]{2,}\.internal(?:\.[a-z]{2,})?\b",
        EntitySeverity.MEDIUM,
        score=0.80,
        flags=0,
    ),
    RegexPattern(
        "HARDCODED_SECRET_ENV",
        r"""(?:SECRET|TOKEN|KEY|PASSWORD|CREDENTIAL)\s*=\s*[\"'][^\"']{8,}[\"']""",
        EntitySeverity.HIGH,
        score=0.85,
    ),
]

# Pre-compile all patterns
_COMPILED: List[Tuple[RegexPattern, re.Pattern]] = [
    (p, re.compile(p.pattern, p.flags)) for p in _PATTERNS
]


# ─────────────────────────────────────────────────────────────────────────────
#  Entropy scanner (catches random-looking secrets regex can't name)
# ─────────────────────────────────────────────────────────────────────────────

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    total = len(s)
    return -sum((f / total) * math.log2(f / total) for f in freq.values())


_HIGH_ENTROPY_RE = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")
_ENTROPY_THRESHOLD = 4.5   # bits; random base64 ≈ 5.9


def _scan_entropy(text: str, field_path: str) -> List[DetectedEntity]:
    results: List[DetectedEntity] = []
    for m in _HIGH_ENTROPY_RE.finditer(text):
        token = m.group()
        if _shannon_entropy(token) >= _ENTROPY_THRESHOLD:
            results.append(DetectedEntity(
                entity_type="HIGH_ENTROPY_SECRET",
                text=token,
                masked_text=_mask(token),
                start=m.start(),
                end=m.end(),
                score=0.70,
                severity=EntitySeverity.HIGH,
                source=DetectionSource.HEURISTIC,
                field_path=field_path,
            ))
    return results


# ─────────────────────────────────────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _mask(text: str) -> str:
    if len(text) <= 8:
        return "***"
    return text[:4] + "****" + text[-4:]


def _deduplicate(entities: List[DetectedEntity]) -> List[DetectedEntity]:
    """Remove overlapping spans, keeping the highest-severity one."""
    if not entities:
        return entities
    entities.sort(key=lambda e: (e.start, -e.score))
    merged: List[DetectedEntity] = []
    last_end = -1
    for e in entities:
        if e.start >= last_end:
            merged.append(e)
            last_end = e.end
    return merged


# ─────────────────────────────────────────────────────────────────────────────
#  Presidio wrapper
# ─────────────────────────────────────────────────────────────────────────────

_presidio_engine: Optional["AnalyzerEngine"] = None


def _get_presidio() -> Optional["AnalyzerEngine"]:
    global _presidio_engine
    if _presidio_engine is not None:
        return _presidio_engine
    if not _PRESIDIO_AVAILABLE:
        return None
    try:
        configuration = {"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]}
        provider = NlpEngineProvider(nlp_configuration=configuration)
        nlp_engine = provider.create_engine()
        _presidio_engine = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
        return _presidio_engine
    except Exception:
        return None


_PRESIDIO_SEVERITY_MAP = {
    "CREDIT_CARD": EntitySeverity.HIGH,
    "US_SSN": EntitySeverity.CRITICAL,
    "EMAIL_ADDRESS": EntitySeverity.LOW,
    "PHONE_NUMBER": EntitySeverity.MEDIUM,
    "PERSON": EntitySeverity.LOW,
    "LOCATION": EntitySeverity.LOW,
    "NRP": EntitySeverity.MEDIUM,
    "IP_ADDRESS": EntitySeverity.MEDIUM,
    "IBAN_CODE": EntitySeverity.HIGH,
    "MEDICAL_LICENSE": EntitySeverity.HIGH,
    "URL": EntitySeverity.LOW,
    "CRYPTO": EntitySeverity.HIGH,
}


def _run_presidio(text: str, field_path: str, threshold: float) -> List[DetectedEntity]:
    engine = _get_presidio()
    if engine is None:
        return []
    try:
        results: List[RecognizerResult] = engine.analyze(text=text, language="en", score_threshold=threshold)
        entities: List[DetectedEntity] = []
        for r in results:
            snippet = text[r.start:r.end]
            entities.append(DetectedEntity(
                entity_type=r.entity_type,
                text=snippet,
                masked_text=_mask(snippet),
                start=r.start,
                end=r.end,
                score=r.score,
                severity=_PRESIDIO_SEVERITY_MAP.get(r.entity_type, EntitySeverity.MEDIUM),
                source=DetectionSource.PRESIDIO,
                field_path=field_path,
            ))
        return entities
    except Exception:
        return []


# ─────────────────────────────────────────────────────────────────────────────
#  Public API
# ─────────────────────────────────────────────────────────────────────────────

def scan_text(
    text: str,
    field_path: str = "",
    enable_regex: bool = True,
    enable_presidio: bool = True,
    enable_entropy: bool = True,
    confidence_threshold: float = 0.6,
) -> List[DetectedEntity]:
    """Run all detection layers against a plain-text string."""
    entities: List[DetectedEntity] = []

    if enable_regex:
        for pattern, compiled in _COMPILED:
            for m in compiled.finditer(text):
                if pattern.score >= confidence_threshold:
                    snippet = m.group()
                    entities.append(DetectedEntity(
                        entity_type=pattern.name,
                        text=snippet,
                        masked_text=_mask(snippet),
                        start=m.start(),
                        end=m.end(),
                        score=pattern.score,
                        severity=pattern.severity,
                        source=DetectionSource.REGEX,
                        field_path=field_path,
                    ))

    if enable_presidio:
        entities.extend(_run_presidio(text, field_path, confidence_threshold))

    if enable_entropy:
        # Only run entropy scanner on tokens not already caught
        entropy_hits = _scan_entropy(text, field_path)
        for hit in entropy_hits:
            already_covered = any(
                e.start <= hit.start and e.end >= hit.end for e in entities
            )
            if not already_covered:
                entities.append(hit)

    return _deduplicate(entities)


def scan_payload(
    payload: dict,
    enable_regex: bool = True,
    enable_presidio: bool = True,
    confidence_threshold: float = 0.6,
) -> List[DetectedEntity]:
    """
    Walk a JSON-serialisable payload and scan every string leaf.
    Returns entities with field_path annotations.
    """
    entities: List[DetectedEntity] = []
    _walk(payload, "", entities, enable_regex, enable_presidio, confidence_threshold)
    return entities


def _walk(
    obj: object,
    path: str,
    out: List[DetectedEntity],
    enable_regex: bool,
    enable_presidio: bool,
    threshold: float,
) -> None:
    if isinstance(obj, str):
        hits = scan_text(
            obj,
            field_path=path,
            enable_regex=enable_regex,
            enable_presidio=enable_presidio,
            confidence_threshold=threshold,
        )
        out.extend(hits)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _walk(v, f"{path}.{k}" if path else k, out, enable_regex, enable_presidio, threshold)
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            _walk(item, f"{path}[{i}]", out, enable_regex, enable_presidio, threshold)
