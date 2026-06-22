"""
Async SQLite audit logger.

Every proxied request (allowed or blocked) gets a row in audit.db
with full entity-type breakdown, risk score, and timing data.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Optional

import aiosqlite

from .config import settings
from .models import AuditEntry, DetectedEntity, ScanResult, StatsResponse

_DB_PATH = settings.audit_db_path
_CREATE_SQL = """
CREATE TABLE IF NOT EXISTS audit_log (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        TEXT    NOT NULL,
    request_id       TEXT    NOT NULL,
    source_ip        TEXT    NOT NULL,
    user_agent       TEXT    NOT NULL,
    target_model     TEXT    NOT NULL,
    entity_count     INTEGER NOT NULL DEFAULT 0,
    entity_types     TEXT    NOT NULL DEFAULT '[]',
    risk_score       INTEGER NOT NULL DEFAULT 0,
    was_blocked      INTEGER NOT NULL DEFAULT 0,
    block_reason     TEXT,
    redaction_count  INTEGER NOT NULL DEFAULT 0,
    scan_duration_ms REAL    NOT NULL DEFAULT 0,
    payload_bytes    INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_timestamp  ON audit_log (timestamp);
CREATE INDEX IF NOT EXISTS idx_blocked    ON audit_log (was_blocked);
CREATE INDEX IF NOT EXISTS idx_risk_score ON audit_log (risk_score);
"""


async def _get_db() -> aiosqlite.Connection:
    os.makedirs(os.path.dirname(_DB_PATH) or ".", exist_ok=True)
    db = await aiosqlite.connect(_DB_PATH)
    db.row_factory = aiosqlite.Row
    await db.executescript(_CREATE_SQL)
    await db.commit()
    return db


async def log_request(
    source_ip: str,
    user_agent: str,
    target_model: str,
    scan_result: ScanResult,
    payload_bytes: int,
) -> str:
    request_id = str(uuid.uuid4())
    entity_types = list({e.entity_type for e in scan_result.entities})
    redaction_count = sum(1 for e in scan_result.entities if not scan_result.was_blocked)

    db = await _get_db()
    try:
        await db.execute(
            """
            INSERT INTO audit_log
                (timestamp, request_id, source_ip, user_agent, target_model,
                 entity_count, entity_types, risk_score, was_blocked,
                 block_reason, redaction_count, scan_duration_ms, payload_bytes)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                datetime.utcnow().isoformat(),
                request_id,
                source_ip,
                user_agent,
                target_model,
                len(scan_result.entities),
                json.dumps(entity_types),
                scan_result.risk_score,
                int(scan_result.was_blocked),
                scan_result.block_reason,
                redaction_count,
                round(scan_result.scan_duration_ms, 2),
                payload_bytes,
            ),
        )
        await db.commit()
    finally:
        await db.close()

    return request_id


async def get_recent(limit: int = 50) -> List[AuditEntry]:
    db = await _get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        )
        rows = await cursor.fetchall()
        entries = []
        for row in rows:
            entries.append(AuditEntry(
                id=row["id"],
                timestamp=datetime.fromisoformat(row["timestamp"]),
                request_id=row["request_id"],
                source_ip=row["source_ip"],
                user_agent=row["user_agent"],
                target_model=row["target_model"],
                entity_count=row["entity_count"],
                entity_types=json.loads(row["entity_types"]),
                risk_score=row["risk_score"],
                was_blocked=bool(row["was_blocked"]),
                block_reason=row["block_reason"],
                redaction_count=row["redaction_count"],
                scan_duration_ms=row["scan_duration_ms"],
                payload_bytes=row["payload_bytes"],
            ))
        return entries
    finally:
        await db.close()


async def get_stats(uptime_seconds: float) -> StatsResponse:
    db = await _get_db()
    try:
        # Totals
        row = await (await db.execute(
            "SELECT COUNT(*) total, SUM(was_blocked) blocked, "
            "SUM(redaction_count) redacted, SUM(entity_count) entities, "
            "AVG(risk_score) avg_risk FROM audit_log"
        )).fetchone()

        # Entity type breakdown
        breakdown: Dict[str, int] = {}
        async with db.execute("SELECT entity_types FROM audit_log WHERE entity_count > 0") as cur:
            async for r in cur:
                for t in json.loads(r["entity_types"]):
                    breakdown[t] = breakdown.get(t, 0) + 1

        # Requests last hour
        one_hour_ago = (datetime.utcnow() - timedelta(hours=1)).isoformat()
        hour_row = await (await db.execute(
            "SELECT COUNT(*) cnt FROM audit_log WHERE timestamp > ?", (one_hour_ago,)
        )).fetchone()

        return StatsResponse(
            total_requests=row["total"] or 0,
            total_blocked=row["blocked"] or 0,
            total_redacted=row["redacted"] or 0,
            total_entities_caught=row["entities"] or 0,
            avg_risk_score=round(row["avg_risk"] or 0, 1),
            entity_type_breakdown=breakdown,
            requests_last_hour=hour_row["cnt"] or 0,
            uptime_seconds=round(uptime_seconds, 1),
        )
    finally:
        await db.close()


async def purge_old_records() -> int:
    cutoff = (datetime.utcnow() - timedelta(days=settings.audit_retention_days)).isoformat()
    db = await _get_db()
    try:
        cursor = await db.execute("DELETE FROM audit_log WHERE timestamp < ?", (cutoff,))
        await db.commit()
        return cursor.rowcount
    finally:
        await db.close()
