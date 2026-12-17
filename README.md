# `klarion-guard` (Python SDK)

Official zero-dependency Anti-AI-Agent defense SDK for **Klarion Guard Cloud** (`https://klarion.sh`).

## Install

```bash
pip install klarion-guard
```

## FastAPI / Starlette ASGI Middleware

```python
import os
from fastapi import FastAPI
from klarion_guard import KlarionASGIFirewall

app = FastAPI()
app.add_middleware(
    KlarionASGIFirewall,
    site=os.environ["GUARD_SITE"],
    secret=os.environ["GUARD_EDGE_SECRET"],
    endpoint=os.environ.get("GUARD_ENDPOINT", "https://klarion.sh"),
    timeout_ms=150,
    fail_closed=False,
)
```
