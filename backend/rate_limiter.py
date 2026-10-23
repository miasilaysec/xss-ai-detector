import time
from collections import deque, defaultdict
from fastapi import Request

# Simple in-memory rate limiter
# keys: identifier -> deque of timestamps
_REQUESTS = defaultdict(deque)

# Limits (per identifier): public 30/min, api_key 600/min
PUBLIC_LIMIT = (30, 60)  # 30 requests per 60 seconds
API_KEY_LIMIT = (600, 60)

def _cleanup(deq, window):
    now = time.time()
    while deq and deq[0] < now - window:
        deq.popleft()

def allowed(request: Request, api_key: str | None = None) -> bool:
    """
    Return True if request allowed. Identifier: api_key if provided else client host.
    """
    ident = api_key or (request.client.host if request.client else "anon")
    deq = _REQUESTS[ident]
    limit, window = API_KEY_LIMIT if api_key else PUBLIC_LIMIT
    _cleanup(deq, window)
    if len(deq) >= limit:
        return False
    deq.append(time.time())
    return True

