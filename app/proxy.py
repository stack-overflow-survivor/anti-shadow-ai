"""
Async HTTP forwarding layer.

Accepts the cleaned (post-redaction) payload, swaps the client's
placeholder Authorization header for the real downstream API key,
then streams the upstream response back to the caller.
"""
from __future__ import annotations

import json
from typing import AsyncIterator, Optional

import httpx

from .config import settings

# Single shared async client for connection pooling
_client: Optional[httpx.AsyncClient] = None


def _get_client() -> httpx.AsyncClient:
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.AsyncClient(
            timeout=httpx.Timeout(connect=10.0, read=120.0, write=30.0, pool=10.0),
            follow_redirects=True,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        )
    return _client


async def close_client() -> None:
    global _client
    if _client and not _client.is_closed:
        await _client.aclose()
        _client = None


def _build_headers(original_headers: dict, upstream: str) -> dict:
    """
    Inject the real downstream API key and strip gateway-specific headers.
    """
    headers = {
        k: v for k, v in original_headers.items()
        if k.lower() not in {"host", "content-length", "transfer-encoding", "connection"}
    }

    if upstream == "openai":
        if settings.openai_api_key:
            headers["Authorization"] = f"Bearer {settings.openai_api_key}"
    elif upstream == "anthropic":
        if settings.anthropic_api_key:
            headers["x-api-key"] = settings.anthropic_api_key
            headers["anthropic-version"] = "2023-06-01"
        headers.pop("Authorization", None)

    return headers


def _resolve_upstream_url(path: str) -> tuple[str, str]:
    """
    Map a request path like /v1/chat/completions to the correct upstream
    base URL.  Returns (upstream_name, full_url).
    """
    # Anthropic paths start with /v1/messages
    if path.startswith("/v1/messages"):
        return "anthropic", settings.anthropic_base_url + path
    # Everything else → OpenAI
    return "openai", settings.openai_base_url + path


async def forward_request(
    method: str,
    path: str,
    headers: dict,
    payload: dict,
) -> httpx.Response:
    """
    Forward a single (non-streaming) request and return the full response.
    """
    upstream, url = _resolve_upstream_url(path)
    real_headers = _build_headers(headers, upstream)

    response = await _get_client().request(
        method=method.upper(),
        url=url,
        headers=real_headers,
        json=payload,
    )
    return response


async def forward_stream(
    method: str,
    path: str,
    headers: dict,
    payload: dict,
) -> AsyncIterator[bytes]:
    """
    Forward a streaming (SSE) request and yield raw bytes chunks.
    """
    upstream, url = _resolve_upstream_url(path)
    real_headers = _build_headers(headers, upstream)

    async with _get_client().stream(
        method=method.upper(),
        url=url,
        headers=real_headers,
        json=payload,
    ) as response:
        async for chunk in response.aiter_bytes():
            yield chunk


def build_mock_response(model: str = "gpt-4o") -> dict:
    """
    Return a valid-looking OpenAI response for demo/test mode
    (when no real upstream key is configured).
    """
    return {
        "id": "chatcmpl-demo-gateway-response",
        "object": "chat.completion",
        "created": 1700000000,
        "model": model,
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": (
                    "✅ **Anti-Shadow AI Gateway** — request processed successfully.\n\n"
                    "Your message was scanned for sensitive data before being forwarded. "
                    "No real upstream key is configured in this demo environment, "
                    "so this is a mock response.\n\n"
                    "In production, configure `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` "
                    "as environment variables."
                ),
            },
            "finish_reason": "stop",
            "logprobs": None,
        }],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }
