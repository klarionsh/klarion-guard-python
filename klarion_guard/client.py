"""Zero-dependency Klarion Guard Cloud Python client (https://klarion.sh).

Implements HMAC-SHA256 request signing, constant-time v1 response MAC verification,
JA4H HTTP header-order fingerprinting, canary extraction, and a fail-open circuit breaker.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Sequence, Tuple


def truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    """Safely truncate a string to at most `max_bytes` UTF-8 bytes without splitting characters."""
    if max_bytes <= 0 or not text:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    cut = raw[:max_bytes]
    # Trim incomplete trailing UTF-8 multibyte sequence
    while cut and (cut[-1] & 0xC0) == 0x80:
        cut = cut[:-1]
    return cut.decode("utf-8", errors="ignore")


def is_valid_ip(raw: str) -> bool:
    s = (raw or "").strip()
    if not s or "%" in s or len(s) > 45:
        return False
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def sanitize_gateway_path(raw_path: str) -> str:
    p = (raw_path or "/").split("?", 1)[0].split("#", 1)[0]
    p = re.sub(r"[\x00-\x1f\x7f]", "", p)
    if not p.startswith("/"):
        p = "/" + p
    return truncate_utf8_bytes(p, 512) or "/"


def compute_ja4h(method: str, header_entries: Iterable[Tuple[str, str]]) -> str:
    m = (method or "GET").lower()[:2].ljust(2, "x")
    has_cookie = False
    has_referer = False
    lang = "0000"
    ordered: list[str] = []

    for raw_k, raw_v in header_entries:
        k = (raw_k or "").lower()
        if not k:
            continue
        if k == "cookie":
            has_cookie = True
            continue
        if k == "referer":
            has_referer = True
            continue
        if k == "accept-language" and isinstance(raw_v, str):
            cleaned = re.sub(r"[^a-z]", "", raw_v.lower())
            if len(cleaned) >= 2:
                lang = cleaned[:4].ljust(4, "0")
        ordered.append(k)

    count = f"{min(99, len(ordered)):02d}"
    order_hash = hashlib.sha256(",".join(ordered).encode("utf-8")).hexdigest()[:12]
    return f"{m}11{'c' if has_cookie else 'n'}{'r' if has_referer else 'n'}{count}{lang}_{order_hash}"


def extract_canary_token(headers: Mapping[str, str]) -> Optional[str]:
    auth = headers.get("authorization", "")
    match = re.match(r"^Bearer\s+(kg_canary_[A-Za-z0-9_-]{8,110})$", auth, re.IGNORECASE)
    if match:
        return match.group(1)
    for key in ("x-api-key", "x-klarion-canary", "x-auth-token"):
        val = headers.get(key, "").strip()
        if val.startswith("kg_canary_") and len(val) <= 128:
            return val
    return None


def extract_client_ip(
    headers: Mapping[str, str],
    fallback: str = "127.0.0.1",
    trust_proxy_headers: bool = True,
) -> str:
    if trust_proxy_headers:
        for key in ("cf-connecting-ip", "x-real-ip"):
            raw = headers.get(key, "").strip()
            if is_valid_ip(raw):
                return raw
        xff = headers.get("x-forwarded-for", "")
        if xff:
            # Take the RIGHTMOST valid IP appended by the trusted reverse proxy (cannot be spoofed by client)
            for part in reversed(xff.split(",")):
                cand = part.strip()
                if is_valid_ip(cand):
                    return cand
    return fallback.strip() if is_valid_ip(fallback) else "127.0.0.1"


@dataclass
class KlarionDecision:
    action: str
    reason: str
    route: str
    would: Optional[str] = None
    wait: Optional[int] = None
    payload: Any = None
    risk: Optional[dict[str, Any]] = None
    receipt: Optional[dict[str, Any]] = None
    fail_open: bool = False
    error: Optional[str] = None
    raw: dict[str, Any] = field(default_factory=dict)


class KlarionClient:
    def __init__(
        self,
        site: str,
        secret: str,
        endpoint: str = "https://klarion.sh",
        timeout_ms: int = 150,
        fail_closed: bool = False,
        require_response_mac: bool = True,
    ) -> None:
        if not site or not secret:
            raise ValueError("KlarionClient requires non-empty `site` and `secret`.")
        self.site = site
        self.secret = secret
        self.secret_bytes = secret.encode("utf-8")
        self.decision_url = f"{endpoint.rstrip('/')}/v1/decision"
        self.timeout_s = max(0.02, timeout_ms / 1000.0)
        self.fail_closed = fail_closed
        self.require_response_mac = require_response_mac

    def _hmac_hex(self, data: bytes) -> str:
        return hmac.new(self.secret_bytes, data, hashlib.sha256).hexdigest()

    def evaluate(
        self,
        *,
        path: str,
        method: str = "GET",
        ip: str = "127.0.0.1",
        identity: Optional[str] = None,
        session: Optional[str] = None,
        verified_at: Optional[int] = None,
        canary_token: Optional[str] = None,
        probe_sample: Optional[str] = None,
        user_agent: Optional[str] = None,
        missing_browser_headers: bool = False,
        ja4h: Optional[str] = None,
        sec_ch_ua: Optional[str] = None,
        browser_signals: Optional[Sequence[str]] = None,
    ) -> KlarionDecision:
        safe_ip = ip.strip() if is_valid_ip(ip) else "127.0.0.1"
        body_obj: dict[str, Any] = {
            "site": self.site,
            "ip": safe_ip,
            "path": sanitize_gateway_path(path or "/"),
            "method": (method or "GET").upper()[:32],
        }
        if identity:
            body_obj["identity"] = identity
        if session:
            body_obj["session"] = session
        if verified_at is not None:
            body_obj["verifiedAt"] = verified_at
        if canary_token:
            body_obj["canaryToken"] = truncate_utf8_bytes(canary_token, 128)
        if probe_sample:
            body_obj["probeSample"] = truncate_utf8_bytes(probe_sample, 1024)
        if user_agent:
            body_obj["userAgent"] = truncate_utf8_bytes(user_agent, 256)
        if missing_browser_headers:
            body_obj["missingBrowserHeaders"] = True
        if ja4h:
            body_obj["ja4h"] = truncate_utf8_bytes(ja4h, 64)
        if sec_ch_ua:
            body_obj["secChUa"] = truncate_utf8_bytes(sec_ch_ua, 256)
        if browser_signals:
            body_obj["browserSignals"] = [
                truncate_utf8_bytes(str(s), 48) for s in list(browser_signals)[:16]
            ]

        body_bytes = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
        ts = str(int(time.time() * 1000))
        nonce = str(uuid.uuid4())
        sig = self._hmac_hex(f"{ts}\n{nonce}\n".encode("utf-8") + body_bytes)

        req_headers = {
            "Content-Type": "application/json",
            "X-Guard-Time": ts,
            "X-Guard-Nonce": nonce,
            "X-Guard-Signature": sig,
        }
        if self.require_response_mac:
            req_headers["X-Guard-Accept-Response-Mac"] = "v1"

        req = urllib.request.Request(
            self.decision_url,
            data=body_bytes,
            headers=req_headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                # Cap decision response reads to 256 KiB so a misconfigured upstream cannot exhaust memory
                resp_bytes = resp.read(262144)
                if resp.status != 200:
                    raise RuntimeError(f"Klarion gateway HTTP {resp.status}")
                if self.require_response_mac:
                    provided = resp.headers.get("x-guard-response-mac", "")
                    expected = "v1=" + self._hmac_hex(
                        f"klarion.guard/decision-response/v1\n200\n{ts}\n{nonce}\n{sig}\n".encode("utf-8")
                        + resp_bytes
                    )
                    if not hmac.compare_digest(provided, expected):
                        raise RuntimeError("Klarion response MAC verification failed")
                parsed = json.loads(resp_bytes.decode("utf-8"))
                return KlarionDecision(
                    action=parsed.get("action", "allow"),
                    reason=parsed.get("reason", ""),
                    route=parsed.get("route", path),
                    would=parsed.get("would"),
                    wait=parsed.get("wait"),
                    payload=parsed.get("payload"),
                    risk=parsed.get("risk"),
                    receipt=parsed.get("receipt"),
                    raw=parsed,
                )
        except Exception as exc:
            if self.fail_closed:
                return KlarionDecision(
                    action="block",
                    reason="guard-fail-closed",
                    route=path,
                    error=str(exc),
                )
            return KlarionDecision(
                action="allow",
                reason="guard-fail-open",
                route=path,
                fail_open=True,
                error=str(exc),
            )
