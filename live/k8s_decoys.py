"""Kubernetes operations for decoys (the MAPE-K Execute stage).

Decoys are rendered from the predefined deploy/deception/decoy-template.yaml
and managed only in the deception namespace, using the least-privilege
ids-controller service account. Only resources labelled
app.kubernetes.io/managed-by=ids-deception-controller are ever modified.
"""
from __future__ import annotations

import json
import re
from string import Template
from typing import Any

import yaml

from live.config import load_config, project_path
from live.logging_setup import get_logger

log = get_logger(__name__)
MANAGED_BY = "ids-deception-controller"
SELECTOR = f"app.kubernetes.io/managed-by={MANAGED_BY}"
_NAME_RE = re.compile(r"^decoy-[a-z0-9-]{1,40}$")


class DecoyError(RuntimeError):
    pass


NODE_LABEL = "ids/node"


def node_slug(node: str | None) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(node or "").lower()).strip("-")[:20].strip("-")


def decoy_name(profile: str, node: str | None = None) -> str:
    """decoy-<profile>, or decoy-<profile>-<node> for a decoy pinned to the attacked pod's node."""
    slug = node_slug(node)
    return f"decoy-{profile}-{slug}" if slug else f"decoy-{profile}"


class DecoyManager:
    def __init__(self, cfg: dict[str, Any] | None = None, api_client=None):
        from kubernetes import client, config as kconfig

        self.cfg = cfg or load_config()
        d = self.cfg["deception"]
        self.ns = d["namespace"]
        self.profiles = d["profiles"]
        self.max_replicas = int(d["max_replicas"])
        self.template = project_path(d["template"]).read_text()
        if api_client is None:
            from live.kube import KubeUnavailable, api_client as _api_client
            try:
                api_client, _ = _api_client(self.cfg)
            except KubeUnavailable as e:
                raise DecoyError(str(e))
        self.apps = client.AppsV1Api(api_client)
        self.core = client.CoreV1Api(api_client)
        self._api_exc = client.exceptions.ApiException

    # --- rendering ------------------------------------------------------------------
    def render(self, profile: str, replicas: int = 1, node: str | None = None) -> tuple[dict, dict]:
        if profile not in self.profiles:
            raise DecoyError(f"unknown decoy profile {profile!r}")
        if not 1 <= int(replicas) <= self.max_replicas:
            raise DecoyError(f"replicas must be 1..{self.max_replicas}")
        name = decoy_name(profile, node)
        if not _NAME_RE.match(name):
            raise DecoyError(f"invalid decoy name {name!r}")
        text = Template(self.template).substitute(
            name=name, profile=profile, port=int(self.profiles[profile]["port"]), replicas=int(replicas))
        docs = [d for d in yaml.safe_load_all(text) if d]
        dep = next(d for d in docs if d["kind"] == "Deployment")
        svc = next(d for d in docs if d["kind"] == "Service")
        if node:
            # Node-specific deception: run the decoy on the node of the attacked pod.
            for obj in (dep, dep["spec"]["template"]):
                obj["metadata"]["labels"][NODE_LABEL] = node_slug(node)
            dep["spec"]["template"]["spec"]["nodeSelector"] = {"kubernetes.io/hostname": node}
        return dep, svc

    # --- operations -----------------------------------------------------------------
    def deploy(self, profile: str, replicas: int = 1, node: str | None = None) -> dict[str, Any]:
        dep, svc = self.render(profile, replicas, node)
        name = dep["metadata"]["name"]
        try:
            self.apps.create_namespaced_deployment(self.ns, dep, _request_timeout=(5, 15))
        except self._api_exc as e:
            if e.status == 409:
                raise DecoyError(f"{name} already exists") from e
            raise DecoyError(f"deployment create failed: {e.reason}") from e
        try:
            created = self.core.create_namespaced_service(self.ns, svc, _request_timeout=(5, 15))
        except self._api_exc as e:
            if e.status != 409:
                self._delete(name)
                raise DecoyError(f"service create failed: {e.reason}") from e
            created = self.core.read_namespaced_service(name, self.ns, _request_timeout=(5, 15))
        return {"name": name, "service_ip": created.spec.cluster_ip, "port": int(self.profiles[profile]["port"]), "node": node}

    def _owned(self, name: str) -> bool:
        try:
            dep = self.apps.read_namespaced_deployment(name, self.ns, _request_timeout=(5, 15))
        except self._api_exc as e:
            if e.status == 404:
                return False
            raise
        return (dep.metadata.labels or {}).get("app.kubernetes.io/managed-by") == MANAGED_BY

    def scale(self, name: str, replicas: int) -> None:
        if not 1 <= replicas <= self.max_replicas:
            raise DecoyError(f"replicas must be 1..{self.max_replicas}")
        if not self._owned(name):
            raise DecoyError(f"{name} is not a managed decoy")
        self.apps.patch_namespaced_deployment_scale(name, self.ns, {"spec": {"replicas": replicas}}, _request_timeout=(5, 15))

    def _delete(self, name: str) -> None:
        for fn in (self.apps.delete_namespaced_deployment, self.core.delete_namespaced_service):
            try:
                fn(name, self.ns, _request_timeout=(5, 15))
            except self._api_exc as e:
                if e.status != 404:
                    raise

    def remove(self, name: str) -> bool:
        """Delete a managed decoy. Returns False if it no longer exists."""
        if not _NAME_RE.match(name):
            raise DecoyError(f"invalid decoy name {name!r}")
        if not self._owned(name):
            try:  # a leftover service without its deployment
                svc = self.core.read_namespaced_service(name, self.ns, _request_timeout=(5, 15))
                if (svc.metadata.labels or {}).get("app.kubernetes.io/managed-by") == MANAGED_BY:
                    self.core.delete_namespaced_service(name, self.ns, _request_timeout=(5, 15))
            except self._api_exc:
                pass
            return False
        self._delete(name)
        return True

    def list_decoys(self) -> dict[str, dict[str, Any]]:
        deps = self.apps.list_namespaced_deployment(self.ns, label_selector=SELECTOR, _request_timeout=(5, 15)).items
        svcs = {s.metadata.name: s for s in self.core.list_namespaced_service(self.ns, label_selector=SELECTOR, _request_timeout=(5, 15)).items}
        try:
            eps = {e.metadata.name: sum(len(ss.addresses or []) for ss in (e.subsets or []))
                   for e in self.core.list_namespaced_endpoints(self.ns, label_selector=SELECTOR, _request_timeout=(5, 15)).items}
        except self._api_exc:   # older RBAC without endpoints read: fall back to pod readiness only
            eps = None
        out = {}
        for d in deps:
            name = d.metadata.name
            svc = svcs.get(name)
            out[name] = {
                "name": name, "profile": (d.metadata.labels or {}).get("ids/profile"),
                "node": ((d.spec.template.spec.node_selector or {}).get("kubernetes.io/hostname")
                         if d.spec.template and d.spec.template.spec else None),
                "replicas": d.spec.replicas or 0, "ready_replicas": d.status.ready_replicas or 0,
                "created": d.metadata.creation_timestamp.isoformat() if d.metadata.creation_timestamp else None,
                "service_ip": svc.spec.cluster_ip if svc else None,
                "port": svc.spec.ports[0].port if svc and svc.spec.ports else None,
                "service": svc is not None,
                # Ready addresses behind the Service: the decoy is reachable only when this is > 0.
                "endpoints": None if eps is None else eps.get(name, 0),
            }
        return out

    def decoy_pods(self) -> list[dict[str, Any]]:
        """Every decoy pod as Kubernetes reports it right now (name, node, IP, phase, readiness)."""
        out = []
        for p in self.core.list_namespaced_pod(self.ns, label_selector=SELECTOR, _request_timeout=(5, 15)).items:
            conds = {c.type: c.status for c in (p.status.conditions or [])} if p.status else {}
            out.append({"pod": p.metadata.name, "namespace": self.ns, "decoy": (p.metadata.labels or {}).get("ids/decoy"),
                        "node": p.spec.node_name if p.spec else None, "ip": p.status.pod_ip if p.status else None,
                        "phase": p.status.phase if p.status else None, "ready": conds.get("Ready") == "True",
                        "deleting": p.metadata.deletion_timestamp is not None,
                        "created": p.metadata.creation_timestamp.isoformat() if p.metadata.creation_timestamp else None})
        return sorted(out, key=lambda r: r["created"] or "")

    def interaction_lines(self, name: str, since_seconds: int) -> list[tuple[str, dict[str, Any]]]:
        """(pod, parsed JSON line) for request log lines of a decoy's pods."""
        pods = self.core.list_namespaced_pod(self.ns, label_selector=f"ids/decoy={name}", _request_timeout=(5, 15)).items
        out = []
        for p in pods:
            if p.status.phase not in ("Running", "Succeeded", "Failed"):
                continue
            try:
                text = self.core.read_namespaced_pod_log(p.metadata.name, self.ns, since_seconds=since_seconds, _request_timeout=(5, 15))
            except self._api_exc as e:
                log.warning("log read failed for %s: %s", p.metadata.name, e.reason)
                continue
            for line in text.splitlines():
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict) and "method" in rec:
                    out.append((p.metadata.name, rec))
        return out

    def recent_events(self, namespace: str, limit: int = 20) -> list[dict[str, Any]]:
        evs = self.core.list_namespaced_event(namespace, _request_timeout=(5, 15)).items
        evs.sort(key=lambda e: (e.last_timestamp or e.event_time or e.metadata.creation_timestamp), reverse=True)
        return [{"namespace": namespace, "type": e.type, "reason": e.reason, "object": f"{e.involved_object.kind}/{e.involved_object.name}",
                 "message": (e.message or "")[:300],
                 "time": str(e.last_timestamp or e.event_time or e.metadata.creation_timestamp)} for e in evs[:limit]]
