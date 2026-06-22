"""
Anti-Shadow AI Secure Gateway — FastAPI entry point.

Routes:
  GET  /                        → Dashboard HTML
  GET  /api/stats               → Aggregate stats JSON
  GET  /api/audit               → Recent audit log (JSON)
  POST /api/scan                → Test scanner without forwarding
  WS   /ws/live                 → Real-time audit feed (WebSocket)
  ANY  /v1/*                    → OpenAI-compatible proxy
  ANY  /v1/messages             → Anthropic proxy
"""
from __future__ import annotations

import json
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import audit, detector, proxy, redactor
from .config import settings
from .models import GatewayError, ScanTestRequest, ScanTestResponse

# ── Start time ─────────────────────────────────────────────────────────────────
_START_TIME = time.time()

# ── WebSocket connection manager ───────────────────────────────────────────────

class ConnectionManager:
    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        self.active = [c for c in self.active if c != ws]

    async def broadcast(self, data: dict):
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


manager = ConnectionManager()


# ── App lifecycle ──────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Warm up Presidio on startup (loads spaCy model)
    if settings.enable_presidio:
        try:
            detector._get_presidio()
        except Exception:
            pass
    yield
    await proxy.close_client()


# ── FastAPI app ────────────────────────────────────────────────────────────────

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Intercepts LLM API calls and automatically redacts sensitive data.",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Static files (dashboard)
import os
_STATIC_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static")
if os.path.isdir(_STATIC_DIR):
    app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")


# ── Dashboard ──────────────────────────────────────────────────────────────────

@app.get("/", include_in_schema=False)
async def dashboard():
    html_path = os.path.join(_STATIC_DIR, "index.html")
    if os.path.isfile(html_path):
        return FileResponse(html_path)
    return JSONResponse({"message": f"{settings.app_name} v{settings.app_version}", "docs": "/docs"})


# ── Management API ─────────────────────────────────────────────────────────────

@app.get("/api/stats")
async def get_stats():
    uptime = time.time() - _START_TIME
    return await audit.get_stats(uptime)


@app.get("/api/audit")
async def get_audit(limit: int = 50):
    limit = min(limit, 500)
    entries = await audit.get_recent(limit)
    return [e.model_dump(mode="json") for e in entries]


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "version": settings.app_version,
        "uptime_seconds": round(time.time() - _START_TIME, 1),
        "presidio_available": detector._PRESIDIO_AVAILABLE,
    }


@app.post("/api/scan", response_model=ScanTestResponse)
async def scan_test(req: ScanTestRequest):
    """
    Test the detection engine against arbitrary text without proxying.
    """
    import time as _time
    t0 = _time.perf_counter()

    entities = detector.scan_text(
        req.text,
        enable_regex=settings.enable_regex,
        enable_presidio=settings.enable_presidio,
        confidence_threshold=settings.confidence_threshold,
    )
    result = redactor.process(req.text, entities)

    return ScanTestResponse(
        original=req.text,
        redacted=result.cleaned_text,
        entities=result.entities,
        risk_score=result.risk_score,
        was_blocked=result.was_blocked,
        scan_duration_ms=round((_time.perf_counter() - t0) * 1000, 2),
    )


# ── WebSocket live feed ────────────────────────────────────────────────────────

@app.websocket("/ws/live")
async def websocket_live(ws: WebSocket):
    await manager.connect(ws)
    try:
        while True:
            await ws.receive_text()   # keep alive
    except WebSocketDisconnect:
        manager.disconnect(ws)


# ── Proxy middleware ───────────────────────────────────────────────────────────

async def _process_proxy_request(request: Request, path: str) -> Any:
    """
    Core proxy handler:
      1. Parse body
      2. Scan for sensitive data
      3. Redact or block
      4. Forward to upstream
      5. Log to audit
      6. Broadcast to WebSocket
    """
    # ── Auth check ────────────────────────────────────────────────────────────
    if settings.require_gateway_auth:
        auth = request.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ").strip()
        if token not in settings.valid_gateway_keys:
            raise HTTPException(status_code=401, detail="Invalid gateway API key")

    # ── Read body ─────────────────────────────────────────────────────────────
    try:
        body_bytes = await request.body()
        if len(body_bytes) > settings.max_payload_bytes:
            raise HTTPException(status_code=413, detail="Payload too large")
        payload: Dict = json.loads(body_bytes) if body_bytes else {}
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    source_ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent", "unknown")
    model = payload.get("model", "unknown")
    is_stream = payload.get("stream", False)

    # ── Detect ────────────────────────────────────────────────────────────────
    entities = detector.scan_payload(
        payload,
        enable_regex=settings.enable_regex,
        enable_presidio=settings.enable_presidio,
        confidence_threshold=settings.confidence_threshold,
    )

    # ── Redact / Block ────────────────────────────────────────────────────────
    cleaned_payload, scan_result = redactor.process_payload(payload, entities)

    # ── Audit ─────────────────────────────────────────────────────────────────
    request_id = await audit.log_request(
        source_ip=source_ip,
        user_agent=user_agent,
        target_model=model,
        scan_result=scan_result,
        payload_bytes=len(body_bytes),
    )

    # ── Broadcast to dashboard ─────────────────────────────────────────────────
    await manager.broadcast({
        "type": "request",
        "request_id": request_id,
        "model": model,
        "entity_count": len(entities),
        "entity_types": list({e.entity_type for e in entities}),
        "risk_score": scan_result.risk_score,
        "was_blocked": scan_result.was_blocked,
        "was_modified": scan_result.was_modified,
        "scan_duration_ms": round(scan_result.scan_duration_ms, 2),
        "source_ip": source_ip,
    })

    # ── Block response ────────────────────────────────────────────────────────
    if scan_result.was_blocked:
        error_body = GatewayError(
            error=scan_result.block_reason or "Request blocked by security policy",
            code="GATEWAY_BLOCKED",
            blocked=True,
            entities_detected=list({e.entity_type for e in entities}),
        )
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "message": error_body.error,
                    "type": "gateway_security_error",
                    "code": error_body.code,
                    "entities_detected": error_body.entities_detected,
                    "request_id": request_id,
                }
            },
        )

    # ── Demo / no upstream key ────────────────────────────────────────────────
    no_key = not settings.openai_api_key and not settings.anthropic_api_key
    if no_key:
        mock = proxy.build_mock_response(model)
        mock["_gateway"] = {
            "request_id": request_id,
            "entities_redacted": len(entities),
            "risk_score": scan_result.risk_score,
            "mode": "demo",
        }
        return JSONResponse(content=mock)

    # ── Forward ────────────────────────────────────────────────────────────────
    forward_headers = dict(request.headers)
    if is_stream:
        async def stream_generator():
            async for chunk in proxy.forward_stream(
                request.method, f"/{path}", forward_headers, cleaned_payload
            ):
                yield chunk

        return StreamingResponse(
            stream_generator(),
            media_type="text/event-stream",
            headers={"X-Gateway-Request-Id": request_id},
        )
    else:
        upstream_response = await proxy.forward_request(
            request.method, f"/{path}", forward_headers, cleaned_payload
        )
        return JSONResponse(
            content=upstream_response.json(),
            status_code=upstream_response.status_code,
            headers={"X-Gateway-Request-Id": request_id},
        )


@app.api_route("/v1/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
async def proxy_openai(request: Request, path: str):
    return await _process_proxy_request(request, f"v1/{path}")


@app.api_route("/anthropic/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
async def proxy_anthropic(request: Request, path: str):
    return await _process_proxy_request(request, f"anthropic/{path}")
