"""Password login for a dashboard that is reachable from the internet.

Off unless a password is set, so the local setup keeps working without a login:
    DASHBOARD_PASSWORD        full control (launch attacks, deception, retrain, updates)
    DASHBOARD_VIEW_PASSWORD   optional: read-only viewer, e.g. for reviewers (no changes allowed)
In the cluster both come from the Secret ids-system/ids-dashboard-auth (scripts/public_link.sh).

A successful login sets an HttpOnly session cookie signed with HMAC-SHA256. A viewer's
session may only read: every POST/PUT/PATCH/DELETE answers 403. Failed logins are slowed
down and an address is locked out for 5 minutes after 8 failures.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

HERE = Path(__file__).resolve().parent
COOKIE = "ids_session"
SESSION_S = 12 * 3600
# Paths that work without a session: the login page and what it needs.
OPEN = ("/healthz", "/login", "/api/auth/login", "/api/auth/me", "/static/fonts/", "/static/login.html")
router = APIRouter()
_FAILS: dict[str, list[float]] = {}


def passwords() -> dict[str, str]:
    out = {}
    if os.environ.get("DASHBOARD_PASSWORD"):
        out["admin"] = os.environ["DASHBOARD_PASSWORD"]
    if os.environ.get("DASHBOARD_VIEW_PASSWORD"):
        out["viewer"] = os.environ["DASHBOARD_VIEW_PASSWORD"]
    return out


def enabled() -> bool:
    return bool(passwords())


def _key() -> bytes:
    # signing key: changes when a password changes, so old sessions end with it
    seed = os.environ.get("DASHBOARD_SESSION_KEY") or "|".join(sorted(passwords().values()))
    return hashlib.sha256(("ids-dashboard|" + seed).encode()).digest()


def _sign(role: str, exp: int) -> str:
    body = f"{role}.{exp}.{secrets.token_hex(8)}"
    mac = hmac.new(_key(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{mac}"


def session_role(request: Request) -> str | None:
    """'admin', 'viewer', or None when the cookie is missing, forged or expired."""
    if not enabled():
        return "admin"
    tok = request.cookies.get(COOKIE) or ""
    parts = tok.split(".")
    if len(parts) != 4:
        return None
    role, exp, nonce, mac = parts
    good = hmac.new(_key(), f"{role}.{exp}.{nonce}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, good) or role not in passwords() or not exp.isdigit() or int(exp) < time.time():
        return None
    return role


def client_ip(request: Request) -> str:
    # behind Cloudflare the real visitor is in CF-Connecting-IP; the socket is the local tunnel
    return request.headers.get("cf-connecting-ip") or (request.client.host if request.client else "?")


async def guard(request: Request, call_next):
    """Middleware: login required for everything but the login page; viewers read only."""
    if not enabled():
        return await call_next(request)
    path = request.url.path
    if path.startswith(OPEN) or path == "/favicon.ico":
        return await call_next(request)
    role = session_role(request)
    if role is None:
        if path.startswith("/api/"):
            return JSONResponse({"detail": "login required"}, status_code=401)
        return RedirectResponse("/login", status_code=303)
    if role == "viewer" and request.method not in ("GET", "HEAD", "OPTIONS") and path != "/api/auth/logout":
        return JSONResponse({"detail": "read-only access: log in with the admin password to change anything"},
                            status_code=403)
    response = await call_next(request)
    return response


class Login(BaseModel):
    password: str


@router.get("/login")
def login_page():
    return FileResponse(HERE / "static" / "login.html")


@router.post("/api/auth/login")
def login(req: Login, request: Request):
    ip, now = client_ip(request), time.time()
    fails = [t for t in _FAILS.get(ip, []) if now - t < 300]
    if len(fails) >= 8:
        return JSONResponse({"detail": "too many wrong passwords: try again in 5 minutes"}, status_code=429)
    role = next((r for r, p in passwords().items()
                 if hmac.compare_digest(req.password.encode(), p.encode())), None)
    if role is None:
        fails.append(now)
        _FAILS[ip] = fails
        time.sleep(min(2.0, 0.4 * len(fails)))       # slows down guessing
        return JSONResponse({"detail": "wrong password"}, status_code=401)
    _FAILS.pop(ip, None)
    out = JSONResponse({"role": role})
    secure = request.headers.get("x-forwarded-proto") == "https" or request.url.scheme == "https"
    out.set_cookie(COOKIE, _sign(role, int(now) + SESSION_S), max_age=SESSION_S, httponly=True,
                   samesite="lax", secure=secure, path="/")
    return out


@router.post("/api/auth/logout")
def logout():
    out = JSONResponse({"ok": True})
    out.delete_cookie(COOKIE, path="/")
    return out


@router.get("/api/auth/me")
def me(request: Request) -> dict[str, Any]:
    return {"auth": enabled(), "role": session_role(request)}
