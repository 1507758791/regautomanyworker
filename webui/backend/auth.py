import os
import re

from fastapi import Depends, HTTPException, Request
from .db import get_db


_COOKIE_BASE_NAME = "session_id"
_COOKIE_SCOPE_RE = re.compile(r"[^A-Za-z0-9_-]+")


def session_cookie_name() -> str:
    """Scope the auth cookie so local multi-instance ports do not overwrite each other."""
    instance_name = str(os.environ.get("WEBUI_INSTANCE_NAME", "") or "").strip()
    port = str(os.environ.get("WEBUI_PORT", "") or "").strip()
    scope = instance_name or (port if port and port != "8765" else "")
    safe_scope = _COOKIE_SCOPE_RE.sub("_", scope).strip("_")
    return f"{_COOKIE_BASE_NAME}_{safe_scope}" if safe_scope else _COOKIE_BASE_NAME


def _session_id_from_request(request: Request) -> str | None:
    return request.cookies.get(session_cookie_name())


def current_user(request: Request) -> str:
    session_id = _session_id_from_request(request)
    if not session_id:
        raise HTTPException(status_code=401, detail="not authenticated")
    user = get_db().lookup_session(session_id)
    if not user:
        raise HTTPException(status_code=401, detail="session expired")
    return user


def current_user_optional(request: Request) -> str | None:
    """Return the logged-in user if any, otherwise None (no exception).

    Used by endpoints that accept either a session cookie OR a separate token
    auth path; the route then decides which paths are acceptable.
    """
    session_id = _session_id_from_request(request)
    if not session_id:
        return None
    return get_db().lookup_session(session_id)


CurrentUser = Depends(current_user)
