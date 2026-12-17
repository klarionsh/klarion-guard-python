import os
import re
from klarion_guard import KlarionClient, compute_ja4h

endpoint = os.environ.get("KLARION_TEST_ENDPOINT", "http://127.0.0.1:8080")
site = os.environ["KLARION_TEST_SITE"]
secret = os.environ["KLARION_TEST_SECRET"]

# 1. JA4H determinism
ja4h = compute_ja4h(
    "GET",
    [
        ("host", "api.example.com"),
        ("user-agent", "Mozilla/5.0 Safari/605.1.15"),
        ("accept-language", "en-US,en;q=0.9"),
        ("cookie", "session=1"),
    ],
)
assert re.match(r"^ge11cn03enus_[0-9a-f]{12}$", ja4h), f"unexpected ja4h: {ja4h}"

client = KlarionClient(
    site=site,
    secret=secret,
    endpoint=endpoint,
    timeout_ms=1000,
    require_response_mac=True,
    fail_closed=False,
)

# 2. Clean Safari human -> allowed with verified v1 response MAC
human = client.evaluate(
    ip="192.0.2.81",
    path="/api/symbols",
    method="GET",
    user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 15_2) Safari/605.1.15",
    ja4h=ja4h,
)
assert human.action == "allow", f"expected allow, got {human}"
assert human.receipt and human.receipt.get("proof", {}).get("signature")

# 3. Honeypot decoy on /openapi.json
decoy = client.evaluate(
    ip="198.51.100.181",
    path="/openapi.json",
    method="GET",
    user_agent="SWE-Agent/1.2",
    missing_browser_headers=True,
)
assert decoy.action == "decoy", f"expected decoy, got {decoy}"

# 4. Prototype pollution probe -> instant 403 block
blocked = client.evaluate(
    ip="198.51.100.182",
    path="/api/analyze",
    method="POST",
    probe_sample='{"__proto__":{"isAdmin":true}}',
)
assert blocked.action == "block", f"expected block, got {blocked}"
assert blocked.reason == "exploit-payload-probe"

# 5. Fail-open when gateway is unreachable
offline = KlarionClient(
    site=site,
    secret=secret,
    endpoint="http://127.0.0.1:1",
    timeout_ms=80,
    fail_closed=False,
)
fallback = offline.evaluate(ip="192.0.2.81", path="/api/symbols", method="GET")
assert fallback.action == "allow" and fallback.fail_open is True

print("PASS: klarion-guard Python SDK live E2E (JA4H + HMAC + Response MAC + Decoy + Block + Fail-Open)")
