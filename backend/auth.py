import os
from fastapi import Header, HTTPException

def admin_required(x_admin_token: str | None = Header(None)):
    """
    FastAPI dependency to require admin token in X-Admin-Token header.
    """
    token = os.getenv("ADMIN_TOKEN")
    if not token:
        # If no token set, deny by default for safety
        raise HTTPException(status_code=403, detail="Admin token not configured")
    if x_admin_token != token:
        raise HTTPException(status_code=403, detail="Forbidden")
    return True

