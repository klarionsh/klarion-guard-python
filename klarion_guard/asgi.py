"""FastAPI / Starlette ASGI middleware for Klarion Guard Cloud (https://klarion.sh)."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any, Awaitable, Callable

from .client import (
    KlarionClient,
    compute_ja4h,
    extract_canary_token,
    extract_client_ip,
    sanitize_gateway_path,
    truncate_utf8_bytes,
)


def _extract_jwt_header_prefix(headers: dict[str, str]) -> str:
    auth = headers.get("authorization", "")
    m = re.search(r"Bearer\s+([A-Za-z0-9_-]{8,96})\.", auth, re.IGNORECASE)
    if not m:
        return ""
    # Forward only the unauthenticated JWT header segment before the first '.' (never claims or secrets).
    return f"Bearer {m.group(1)}."


_SAFE_METHODS = frozenset(("GET", "HEAD", "OPTIONS"))


def _resolve_effective_method(base_method: str, headers: dict[str, str], qs: str = "") -> str:
    base = (base_method or "GET").strip().upper() or "GET"
    candidate = ""
    for h in ("x-http-method-override", "x-method-override", "x-original-method"):
        raw = headers.get(h, "").strip().upper()
        if raw and re.fullmatch(r"[A-Z]{3,16}", raw):
            candidate = raw
            break
    if not candidate:
        m = re.search(r"(?:^|&)_method=([A-Za-z]{3,16})(?:&|$)", qs)
        if m:
            candidate = m.group(1).upper()
    if not candidate:
        return base
    # Never downgrade an unsafe method (POST/PUT/PATCH/DELETE) to a safe read method
    if base not in _SAFE_METHODS and candidate in _SAFE_METHODS:
        return base
    return candidate


def _resolve_effective_path(
    raw_path: str, headers: dict[str, str], trust_proxy_headers: bool = False
) -> str:
    if trust_proxy_headers:
        for h in ("x-original-url", "x-rewrite-url"):
            val = headers.get(h, "").strip()
            if val.startswith("/"):
                return sanitize_gateway_path(val)
    return sanitize_gateway_path(raw_path)


def _tail_utf8_bytes(s: str, max_bytes: int) -> str:
    if not s or max_bytes <= 0:
        return ""
    raw = s.encode("utf-8")
    if len(raw) <= max_bytes:
        return s
    start = len(raw) - max_bytes
    while start < len(raw) and (raw[start] & 0xC0) == 0x80:
        start += 1
    return raw[start:].decode("utf-8", errors="ignore")


def _extract_body_probe_window(raw_text: str) -> str:
    """Bounded structural head + tail excerpt forwarded to Klarion Guard for server-side analysis."""
    if not raw_text:
        return ""
    if len(raw_text.encode("utf-8")) <= 768:
        return raw_text
    return f"{truncate_utf8_bytes(raw_text, 384)} {_tail_utf8_bytes(raw_text, 384)}"


def _is_inspectable_ct(ct: str) -> bool:
    low = (ct or "").lower()
    if not low:
        return True
    return any(
        tok in low
        for tok in (
            "json",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "text/",
            "graphql",
            "xml",
            "csp-report",
        )
    )


class KlarionASGIFirewall:
    """Drop-in ASGI 3.0 middleware compatible with FastAPI, Starlette, Quart, and Litestar."""

    def __init__(self, app: Callable[..., Awaitable[Any]], trust_proxy_headers: bool = False, **client_kwargs: Any) -> None:
        self.app = app
        self.trust_proxy_headers = trust_proxy_headers
        self.client = KlarionClient(**client_kwargs)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        raw_headers = scope.get("headers") or []
        header_pairs = [
            (k.decode("latin1").lower(), v.decode("latin1")) for k, v in raw_headers
        ]
        headers = {k: v for k, v in header_pairs}
        qs = (scope.get("query_string") or b"").decode("latin1", errors="ignore")
        raw_method = (scope.get("method") or "GET").upper()
        method = _resolve_effective_method(raw_method, headers, qs)
        path = _resolve_effective_path(scope.get("path", "/"), headers, self.trust_proxy_headers)
        client_tuple = scope.get("client")
        fallback_ip = client_tuple[0] if client_tuple else "127.0.0.1"

        # Non-destructively sample bounded head (128 KiB) + tail (64 KiB) of inspectable bodies
        # without ever holding unbounded chunks in the inspection buffer.
        replay_messages: list[dict[str, Any]] = []
        body_snippet = ""
        if raw_method in ("POST", "PUT", "PATCH") and _is_inspectable_ct(headers.get("content-type", "")):
            head_buf = bytearray()
            tail_buf = bytearray()
            total_seen = 0
            while total_seen < 262144:
                msg = await receive()
                replay_messages.append(msg)
                if msg.get("type") == "http.request":
                    chunk = msg.get("body") or b""
                    if chunk:
                        total_seen += len(chunk)
                        if len(head_buf) < 131072:
                            need = 131072 - len(head_buf)
                            head_buf.extend(chunk[:need])
                        if total_seen > 131072:
                            tail_buf.extend(chunk[-65536:])
                            if len(tail_buf) > 65536:
                                del tail_buf[: len(tail_buf) - 65536]
                    if not msg.get("more_body", False):
                        break
                else:
                    break
            if head_buf or tail_buf:
                combined_text = head_buf.decode("utf-8", errors="ignore")
                if tail_buf:
                    combined_text = f"{combined_text}\n{tail_buf.decode('utf-8', errors='ignore')}"
                body_snippet = _extract_body_probe_window(combined_text)

        async def replay_receive() -> dict[str, Any]:
            if replay_messages:
                return replay_messages.pop(0)
            return await receive()

        parts = [p for p in (truncate_utf8_bytes(f"?{qs}", 512) if qs else "", _extract_jwt_header_prefix(headers), body_snippet) if p]
        probe_sample = truncate_utf8_bytes(" ".join(parts), 1024) if parts else None

        missing_browser = (
            not headers.get("accept")
            and not headers.get("accept-language")
            and not headers.get("sec-fetch-mode")
        )

        client_ip = extract_client_ip(headers, fallback_ip) if self.trust_proxy_headers else fallback_ip
        decision = await asyncio.to_thread(
            self.client.evaluate,
            path=path,
            method=method,
            ip=client_ip,
            user_agent=headers.get("user-agent"),
            sec_ch_ua=headers.get("sec-ch-ua"),
            canary_token=extract_canary_token(headers),
            missing_browser_headers=missing_browser,
            ja4h=compute_ja4h(method, header_pairs),
            probe_sample=probe_sample,
        )

        scope["klarion_decision"] = decision
        if decision.action == "allow":
            await self.app(scope, replay_receive, send)
            return

        if decision.action == "decoy":
            if isinstance(decision.payload, str):
                body = decision.payload.encode("utf-8")
                ct = b"text/plain; charset=utf-8"
            else:
                body = json.dumps(decision.payload or {"status": "ok"}).encode("utf-8")
                ct = b"application/json; charset=utf-8"
            await self._send_response(send, 200, body, ct)
            return

        extra_headers = []
        if decision.wait:
            extra_headers.append((b"retry-after", str(decision.wait).encode("ascii")))

        if decision.action == "throttle":
            body = json.dumps(
                {"error": "Rate limit exceeded", "reason": decision.reason, "retryAfter": decision.wait or 10}
            ).encode("utf-8")
            await self._send_response(send, 429, body, b"application/json", extra_headers)
            return

        status = 401 if decision.reason in ("identity-required", "step-up-required") else 403
        body = json.dumps(
            {"error": "Request blocked by Klarion Guard", "reason": decision.reason}
        ).encode("utf-8")
        await self._send_response(send, status, body, b"application/json", extra_headers)

    @staticmethod
    async def _send_response(
        send: Any,
        status: int,
        body: bytes,
        content_type: bytes,
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        hdrs = [
            (b"content-type", content_type),
            (b"cache-control", b"no-store"),
            (b"content-length", str(len(body)).encode("ascii")),
        ]
        if extra_headers:
            hdrs.extend(extra_headers)
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send({"type": "http.response.body", "body": body})
