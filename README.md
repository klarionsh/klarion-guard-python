# klarion-guard

Python client and ASGI middleware for [Klarion Guard](https://klarion.sh). Uses only the Python standard library (Python 3.10+).

## Install

```bash
pip install klarion-guard
```

## FastAPI / Starlette

```python
import os
from fastapi import FastAPI
from klarion_guard import KlarionASGIFirewall

app = FastAPI()

app.add_middleware(
    KlarionASGIFirewall,
    site=os.environ["KLARION_SITE"],
    secret=os.environ["KLARION_SECRET"],
    endpoint=os.environ.get("KLARION_ENDPOINT", "https://klarion.sh"),
    timeout_ms=150,
    require_response_mac=True,
    fail_closed=False,
    trust_proxy_headers=True,
)
```

## Direct Client (Flask / Django / Custom)

```python
import os
from klarion_guard import KlarionClient, compute_ja4h

client = KlarionClient(
    site=os.environ["KLARION_SITE"],
    secret=os.environ["KLARION_SECRET"],
    endpoint=os.environ.get("KLARION_ENDPOINT", "https://klarion.sh"),
    timeout_ms=150,
)

decision = client.evaluate(
    path="/api/items",
    method="GET",
    ip="203.0.113.10",
    ja4h=compute_ja4h("GET", [("host", "api.example.com")]),
)
```

## Defaults

Every request is signed with HMAC-SHA256 and responses are verified with `X-Guard-Response-Mac` (`v1`). Timeouts default to 150 ms and fail open unless `fail_closed=True`.

## License

MIT
