"""Updates without commands, for the dashboard running inside the cluster (deploy/dashboard).

GitHub Actions publishes a new image (ghcr.io/<owner>/kubernetes-mine-dashboard:latest) on
every push. This module compares the digest of that tag with the image the pod is running
and, when they differ, restarts the Deployment (imagePullPolicy: Always pulls the new one).
It updates on its own when `auto` is on and no attack run is in progress, or from the
System page's "Update now" button. Outside the cluster (WSL) it reports "not in cluster".
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from datetime import datetime, timezone
from typing import Any

from live import db
from live.config import load_config
from live.kube import in_cluster
from live.logging_setup import get_logger

log = get_logger(__name__)
CHECK_EVERY_S = 600
_STATE: dict[str, Any] = {"checked_at": None, "latest": None, "error": None, "updating": False}
_LOCK = threading.Lock()
ACCEPT = ", ".join(["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])


def _core_apps(cfg):
    from kubernetes import client
    from live.kube import api_client
    api, _ = api_client(cfg)
    return client.CoreV1Api(api), client.AppsV1Api(api)


def _own(cfg) -> dict[str, Any]:
    """The pod's own image and the digest it actually runs."""
    name, ns = os.environ.get("POD_NAME"), os.environ.get("POD_NAMESPACE", "ids-system")
    if not name:
        raise RuntimeError("POD_NAME not set (older deploy/dashboard manifest)")
    core, _ = _core_apps(cfg)
    pod = core.read_namespaced_pod(name, ns, _request_timeout=5)
    cs = (pod.status.container_statuses or [None])[0]
    image = pod.spec.containers[0].image
    digest = (cs.image_id or "").split("@")[-1] if cs and "@" in (cs.image_id or "") else None
    owner = next((r.name for r in (pod.metadata.owner_references or []) if r.kind == "ReplicaSet"), None)
    deploy = owner.rsplit("-", 1)[0] if owner else "ids-dashboard"
    return {"image": image, "digest": digest, "namespace": ns, "deployment": deploy, "pod": name}


def _registry_digest(image: str) -> str:
    """Digest of image:tag in its registry (anonymous pull token, as for a public package)."""
    if "@" in image:
        raise RuntimeError("the Deployment pins a digest; nothing to update")
    repo_full, tag = (image.rsplit(":", 1) if ":" in image.split("/")[-1] else (image, "latest"))
    host, _, repo = repo_full.partition("/")
    opener = urllib.request.build_opener()
    with opener.open(f"https://{host}/token?scope=repository:{repo}:pull&service={host}", timeout=10) as r:
        token = json.loads(r.read())["token"]
    req = urllib.request.Request(f"https://{host}/v2/{repo}/manifests/{tag}", method="HEAD",
                                 headers={"Authorization": f"Bearer {token}", "Accept": ACCEPT})
    with opener.open(req, timeout=10) as r:
        d = r.headers.get("Docker-Content-Digest")
    if not d:
        raise RuntimeError("the registry returned no digest")
    return d


def _auto(cfg) -> bool:
    with db.connect(db.db_path(cfg)) as c:
        return (db.kv_get(c, "auto_update", "1") or "1") == "1"


def set_auto(on: bool, cfg: dict[str, Any] | None = None) -> None:
    cfg = cfg or load_config()
    with db.connect(db.db_path(cfg)) as c:
        db.kv_set(c, "auto_update", "1" if on else "0")


def status(cfg: dict[str, Any] | None = None, refresh: bool = False) -> dict[str, Any]:
    cfg = cfg or load_config()
    if not in_cluster():
        return {"in_cluster": False, "note": "Running from a shell (WSL): update with git pull and restart, "
                                             "or deploy into the cluster with scripts/deploy_cluster.sh"}
    out: dict[str, Any] = {"in_cluster": True, "auto": _auto(cfg)}
    try:
        own = _own(cfg)
        out.update(own)
    except Exception as e:  # noqa: BLE001
        return {**out, "error": f"cannot read the dashboard pod: {str(e)[:200]}"}
    with _LOCK:
        stale = refresh or not _STATE["checked_at"] or time.time() - _STATE["checked_at"] > CHECK_EVERY_S
    if stale:
        try:
            latest, err = _registry_digest(own["image"]), None
        except Exception as e:  # noqa: BLE001
            latest, err = None, f"could not check {own['image']}: {str(e)[:160]}"
        with _LOCK:
            _STATE.update(checked_at=time.time(), latest=latest, error=err)
    with _LOCK:
        out.update(latest=_STATE["latest"], error=_STATE["error"], updating=_STATE["updating"],
                   checked_at=datetime.fromtimestamp(_STATE["checked_at"], timezone.utc).isoformat() if _STATE["checked_at"] else None)
    out["update_available"] = bool(out.get("latest") and out.get("digest") and out["latest"] != out["digest"])
    return out


def apply(cfg: dict[str, Any] | None = None, reason: str = "requested from the dashboard") -> dict[str, Any]:
    """Restart the dashboard Deployment so Kubernetes pulls the newest image. The page
    reconnects by itself once the new pod is ready (about a minute)."""
    cfg = cfg or load_config()
    if not in_cluster():
        raise RuntimeError("only the dashboard running inside the cluster can update itself")
    own = _own(cfg)
    _, apps = _core_apps(cfg)
    now = datetime.now(timezone.utc).isoformat()
    apps.patch_namespaced_deployment(own["deployment"], own["namespace"], {"spec": {"template": {"metadata": {
        "annotations": {"kubectl.kubernetes.io/restartedAt": now, "ids/update-reason": reason[:60]}}}}})
    with _LOCK:
        _STATE["updating"] = True
    log.info("self-update: restarting %s/%s to pull the newest image (%s)", own["namespace"], own["deployment"], reason)
    return {"restarting": True, "at": now}


def _busy(cfg) -> bool:
    """An attack run is capturing: never restart in the middle of it."""
    from live import capture as cap
    return bool(cap.read_state(cfg).get("running"))


def start_auto(cfg: dict[str, Any]) -> None:
    if not in_cluster() or _STATE.get("thread"):
        return

    def loop():
        time.sleep(120)                     # let the pod settle after a start
        while True:
            try:
                st = status(cfg, refresh=True)
                if st.get("auto") and st.get("update_available") and not _busy(cfg):
                    apply(cfg, "automatic update: a newer image was published")
            except Exception:  # noqa: BLE001
                log.debug("self-update check failed", exc_info=True)
            time.sleep(CHECK_EVERY_S)
    _STATE["thread"] = threading.Thread(target=loop, name="self-update", daemon=True)
    _STATE["thread"].start()
