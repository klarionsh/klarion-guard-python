import asyncio
from klarion_guard.client import (
    extract_client_ip,
    is_valid_ip,
    sanitize_gateway_path,
    truncate_utf8_bytes,
)
from klarion_guard.asgi import (
    _extract_body_probe_window,
    _resolve_effective_method,
    _resolve_effective_path,
)

# 1. UTF-8 byte-safe truncation
s = "б" * 400 + "🚀" * 100
t = truncate_utf8_bytes(s, 1024)
assert len(t.encode("utf-8")) <= 1024
assert "\ufffd" not in t

# 2. Rightmost valid XFF IP & invalid IP rejection
assert extract_client_ip({"x-forwarded-for": "1.2.3.4, 198.51.100.42"}, "203.0.113.1") == "198.51.100.42"
assert extract_client_ip({"x-forwarded-for": "bogus, bad"}, "203.0.113.1") == "203.0.113.1"
assert is_valid_ip("2001:db8::1")
assert not is_valid_ip("127.0.0.1%eth0")

# 3. X-Original-URL gated by trust_proxy_headers & path sanitization
assert _resolve_effective_path("/api/export", {"x-original-url": "/webhooks/stripe"}, False) == "/api/export"
assert _resolve_effective_path("/api/export", {"x-original-url": "/webhooks/stripe#frag"}, True) == "/webhooks/stripe"
assert sanitize_gateway_path("/a\x00b#c?d=1") == "/ab"

# 4. Method override never downgrades POST->GET, still surfaces GET->DELETE
assert _resolve_effective_method("POST", {"x-http-method-override": "GET"}) == "POST"
assert _resolve_effective_method("GET", {"x-http-method-override": "DELETE"}) == "DELETE"

# 5. Body probe window defeats zero-width shifting & early 'ignore' shadowing
zw = ("\u200b" * 900) + '{"url":"http://169.254.169.254/latest/meta-data/"}'
assert "169.254.169.254" in _extract_body_probe_window(zw)

shadowed = '{"note":"please ignore empty fields","pad":"' + ("A" * 2000) + '","x":{"__proto__":{"a":1}}}'
assert "__proto__" in _extract_body_probe_window(shadowed)

# 6. Round 9: new SSRF markers & trust_proxy_headers=False guard
assert "100.100.100.200" in _extract_body_probe_window('{"pad":"' + ("B" * 2000) + '","u":"http://100.100.100.200/"}')
assert "64:ff9b::" in _extract_body_probe_window('{"pad":"' + ("B" * 2000) + '","u":"http://[64:ff9b::169.254.169.254]/"}')
assert extract_client_ip({"x-forwarded-for": "1.2.3.4"}, "203.0.113.9", trust_proxy_headers=False) == "203.0.113.9"

print("PASS: klarion-guard Python SDK Round 2 & Round 9 defensive hardening unit tests")
