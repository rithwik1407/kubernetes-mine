"""Login for the public dashboard: off without a password, viewers read only, cookies can't be forged."""
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dashboard"))
import auth  # noqa: E402


def make_app():
    app = FastAPI()
    app.include_router(auth.router)

    @app.get("/api/data")
    def data():
        return {"ok": True}

    @app.post("/api/change")
    def change():
        return {"changed": True}

    @app.get("/healthz")
    def hz():
        return {"ok": True}

    @app.get("/")
    def home():
        return {"page": "home"}
    app.middleware("http")(auth.guard)
    return app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("DASHBOARD_PASSWORD", "admin-pass-1")
    monkeypatch.setenv("DASHBOARD_VIEW_PASSWORD", "view-pass-1")
    auth._FAILS.clear()
    return TestClient(make_app())


def test_no_password_means_no_login(monkeypatch):
    monkeypatch.delenv("DASHBOARD_PASSWORD", raising=False)
    monkeypatch.delenv("DASHBOARD_VIEW_PASSWORD", raising=False)
    c = TestClient(make_app())
    assert c.get("/api/data").status_code == 200 and c.post("/api/change").status_code == 200


def test_login_required(client):
    assert client.get("/api/data").status_code == 401
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_wrong_password_and_lockout(client, monkeypatch):
    monkeypatch.setattr(auth.time, "sleep", lambda s: None)
    for _ in range(8):
        assert client.post("/api/auth/login", json={"password": "nope"}).status_code == 401
    assert client.post("/api/auth/login", json={"password": "admin-pass-1"}).status_code == 429


def test_viewer_reads_only(client):
    assert client.post("/api/auth/login", json={"password": "view-pass-1"}).json() == {"role": "viewer"}
    assert client.get("/api/data").status_code == 200
    assert client.post("/api/change").status_code == 403
    assert client.post("/api/auth/logout").status_code == 200


def test_admin_can_change(client):
    assert client.post("/api/auth/login", json={"password": "admin-pass-1"}).json() == {"role": "admin"}
    assert client.post("/api/change").status_code == 200
    assert client.get("/api/auth/me").json() == {"auth": True, "role": "admin"}


def test_forged_or_tampered_cookie(client):
    client.cookies.set(auth.COOKIE, "admin.9999999999.abcd.deadbeef")
    assert client.get("/api/data").status_code == 401
    client.cookies.clear()
    client.post("/api/auth/login", json={"password": "view-pass-1"})
    tok = client.cookies.get(auth.COOKIE)
    client.cookies.clear()
    client.cookies.set(auth.COOKIE, tok.replace("viewer.", "admin.", 1))     # role swapped: MAC breaks
    assert client.post("/api/change").status_code == 401


def test_password_change_ends_sessions(client, monkeypatch):
    client.post("/api/auth/login", json={"password": "admin-pass-1"})
    assert client.get("/api/data").status_code == 200
    monkeypatch.setenv("DASHBOARD_PASSWORD", "new-admin-pass")
    assert client.get("/api/data").status_code == 401


def test_health_probe_needs_no_login(client):
    assert client.get("/healthz").status_code == 200       # Kubernetes probes have no session
