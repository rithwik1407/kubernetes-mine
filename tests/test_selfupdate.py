"""Self-update: digest lookup against a fake registry, and nothing to do outside the cluster."""
import json

from live import selfupdate


class _Resp:
    def __init__(self, body=b"", headers=None):
        self._b, self.headers = body, headers or {}

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Opener:
    def __init__(self):
        self.calls = []

    def open(self, req, timeout=None):
        url = req if isinstance(req, str) else req.full_url
        self.calls.append((url, None if isinstance(req, str) else dict(req.header_items())))
        if "/token?" in url:
            return _Resp(json.dumps({"token": "t0k"}).encode())
        return _Resp(headers={"Docker-Content-Digest": "sha256:abc"})


def test_registry_digest_uses_anonymous_token_and_tag(monkeypatch):
    op = _Opener()
    monkeypatch.setattr(selfupdate.urllib.request, "build_opener", lambda *a: op)
    d = selfupdate._registry_digest("ghcr.io/rithwik1407/kubernetes-mine-dashboard:latest")
    assert d == "sha256:abc"
    assert op.calls[0][0] == ("https://ghcr.io/token?scope=repository:rithwik1407/kubernetes-mine-dashboard:pull"
                              "&service=ghcr.io")
    url, headers = op.calls[1]
    assert url == "https://ghcr.io/v2/rithwik1407/kubernetes-mine-dashboard/manifests/latest"
    assert headers["Authorization"] == "Bearer t0k" and "oci.image.index" in headers["Accept"]


def test_registry_digest_defaults_to_latest(monkeypatch):
    op = _Opener()
    monkeypatch.setattr(selfupdate.urllib.request, "build_opener", lambda *a: op)
    selfupdate._registry_digest("ghcr.io/o/r")
    assert op.calls[1][0].endswith("/manifests/latest")


def test_status_outside_cluster(monkeypatch):
    monkeypatch.setattr(selfupdate, "in_cluster", lambda: False)
    st = selfupdate.status({})
    assert st["in_cluster"] is False and "git pull" in st["note"]
