"""Real-time feed for the dashboard: one Server-Sent Events stream instead of a dozen polls.

GET /api/stream pushes a JSON snapshot about once a second. One background thread builds it
for every open page (each part on its own refresh interval, so a slow query never blocks the
fast ones); with no page open the thread stops. GET /api/live/topology is the cluster map on
its own (the same data the stream carries under "topology").
"""
from __future__ import annotations

import asyncio
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from live import queries
from live.logging_setup import get_logger

log = get_logger("api.stream")
router = APIRouter()

# part -> refresh interval in seconds
INTERVALS = {"metrics": 1.0, "threats": 1.0, "capture": 1.0, "topology": 1.0, "events": 1.5,
             "deception": 2.0, "run": 2.0, "activity": 5.0, "health": 10.0}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# --- parts -----------------------------------------------------------------------------
def topology(cfg: dict[str, Any], engagements: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Every lab pod (targets, decoys, traffic pods that are running or just talked) and who
    talked to whom in the last 30 s, with a per-edge flow rate for the animation."""
    from live import podinfo
    pods = podinfo.get(cfg)
    graph = queries.flow_graph(30, 40, cfg, pods=pods, engagements=engagements or [], recent_seconds=8)
    tl_ns, dec_ns = cfg["traffic_lab"]["namespace"], cfg["deception"]["namespace"]
    target_ns = {str(t.get("host", "")).split(".")[1] for t in cfg["traffic_lab"]["targets"].values()
                 if str(t.get("host", "")).count(".") >= 1}
    app_of = {}
    for key, t in cfg["traffic_lab"]["targets"].items():
        app_of[str(t.get("host", "")).split(".")[0]] = key
    engaged = {e["src_ip"]: e for e in engagements or [] if e.get("state") == "active"}
    in_graph = {n["ip"]: n for n in graph["nodes"]}
    talking = {x for e in graph["edges"] if e["flows"] > 0 for x in (e["src"], e["dst"])}
    nodes: dict[str, dict[str, Any]] = {}
    for ip, p in pods.items():
        ns, labels = p["namespace"], p.get("labels") or {}
        live = p["phase"] in ("Running", "Pending")
        if ns in target_ns and live:
            svc = (p.get("services") or [{}])[0].get("name") or labels.get("app")
            role, label = "target", app_of.get(svc, svc or p["pod"])
        elif ns == dec_ns and live:
            role, label = "decoy", labels.get("ids/profile") or p["pod"].split("-")[1]
        elif ns == tl_ns and (live or ip in talking):       # a finished Job's pod only while its flows are recent
            scen = labels.get("scenario") or ("benign" if "benign" in p["pod"] else "traffic")
            role = "attacker" if (ip in engaged or (in_graph.get(ip) or {}).get("role") == "attacker"
                                  or scen not in ("benign", "web-recon", "traffic")) else "client"
            label = scen.replace("-", "_")
        else:
            continue
        nodes[ip] = {"id": ip, "ip": ip, "pod": p["pod"], "namespace": ns, "node": p.get("node"), "role": role,
                     "label": label, "phase": p["phase"], "engaged": ip in engaged,
                     "severity": (in_graph.get(ip) or {}).get("severity", "benign")}
    for n in graph["nodes"]:                        # pods already gone and sources outside the lab namespaces
        if n["ip"] not in nodes and n["ip"] in talking:
            if str(n.get("label") or "").startswith("traffic-"):
                n = {**n, "label": "_".join(str(n["label"]).split("-")[1:-2]) or n["label"]}
            nodes[n["ip"]] = {"id": n["ip"], "ip": n["ip"], "pod": n.get("label"), "namespace": n.get("namespace"),
                              "node": n.get("node"), "role": "attacker" if n["role"] == "attacker" else
                              ("decoy" if n["role"] == "decoy" else ("target" if n["role"] == "target" else "client")),
                              "label": n.get("label") or n["ip"], "phase": None, "engaged": n["ip"] in engaged,
                              "severity": n.get("severity", "benign")}
    via = {ip: ((e.get("target") or {}).get("ip")) for ip, e in engaged.items()}
    edges = [{"src": e["src"], "dst": e["dst"], "flows": e["flows"], "malicious": e["malicious"],
              "rate": e["rate"], "class": e["class"], "severity": e["severity"], "redirect": bool(e.get("redirect")),
              # a diverted stream is drawn through the app it was aimed at, then on to the decoy
              "via": via.get(e["src"]) if e.get("redirect") and via.get(e["src"]) in nodes else None}
             for e in graph["edges"] if e["src"] in nodes and e["dst"] in nodes]
    return {"at": graph["at"], "nodes": list(nodes.values()), "edges": edges}


def _run_of_pod(cfg: dict[str, Any]) -> dict[str, int]:
    """Job name -> run number, so an engagement shows which run its attacker came from."""
    from live import pipeline
    from live import db
    with db.connect(db.db_path(cfg)) as conn:
        runs = pipeline._numbered(pipeline._runs(conn))
    return {j["job"]: r.get("no") for r in runs for j in r.get("jobs") or []}


def _eng_rows(engs: list[dict[str, Any]], cfg: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        job_run = _run_of_pod(cfg)
    except Exception:  # noqa: BLE001
        job_run = {}
    out = []
    for e in engs:
        rd, tgt, att = e.get("redirect") or {}, e.get("target") or {}, e.get("attacker") or {}
        rows = e.get("decoy_rows") or []
        pod = att.get("pod") or rd.get("pod") or ""
        run_no = next((n for j, n in job_run.items() if pod.startswith(j + "-")), None)
        out.append({"id": e["id"], "state": e["state"], "src_ip": e["src_ip"], "class": e["attack_class"], "run_no": run_no,
                    "attacker_pod": att.get("pod"), "target_pod": tgt.get("pod"),
                    "target": ((tgt.get("services") or [{}])[0]).get("name") or tgt.get("pod"),
                    "decoy": rd.get("decoy") or (e.get("decoys") or [None])[0],
                    "started_at": e["started_at"], "decoy_ready_at": rows[0].get("ready_at") if rows else None,
                    "redirected_at": rd.get("at") if rd.get("applied") else None, "pushed": bool(rd.get("pushed")),
                    "released_at": e.get("released_at"), "reason": e.get("reason"),
                    "decoy_flows": (e.get("traffic") or {}).get("decoy_flows", 0),
                    "target_flows_after": (e.get("traffic") or {}).get("target_flows_since_redirect", 0)})
    return out


def deception_lite(ctl, cfg: dict[str, Any]) -> dict[str, Any]:
    d = ctl.engagement_details(12)
    out = _eng_rows(d["engagements"], cfg)
    st = ctl.status()
    return {"enabled": bool(st.get("enabled")), "loop_running": bool(st.get("loop_running")),
            "decoys": [{"name": p["decoy"], "pod": p["pod"], "ip": p["ip"], "ready": p["ready"], "node": p["node"]}
                       for p in d.get("decoy_pods") or []],
            "engagements": out}


def run_lite(cfg: dict[str, Any], run_id: str | None = None) -> dict[str, Any] | None:
    from live import pipeline
    st = pipeline.run_status(run_id, cfg)
    run = st.get("run")
    if not run:
        return None
    minutes = None
    jobs = []
    for j in st.get("jobs") or []:
        minutes = minutes or run.get("minutes") or (j.get("params") or {}).get("minutes")
        oc, br = j.get("outcome") or {}, j.get("breakdown") or {}
        v = j.get("verification") or (j.get("log_snapshot") or {}).get("verification") or {}
        jobs.append({"job": j["job"], "scenario": j["scenario"], "target": j.get("target_label"),
                     "expect": j.get("expect_class"), "state": j.get("state"),
                     "answered": j.get("answered") if j.get("answered") is not None else v.get("ok"),
                     "first_ts": oc.get("started_at") or v.get("first_ts"), "last_ts": oc.get("ended_at"),
                     "flows": br.get("flows"), "matched": br.get("matched"), "accuracy": br.get("accuracy"),
                     "result": oc.get("result"), "failure": j.get("failure")})
    starts = [j["first_ts"] for j in jobs if j["first_ts"]]
    traffic_start = min(starts) if starts else None
    ends_at = None
    if minutes and traffic_start:
        ends_at = (datetime.fromisoformat(traffic_start) + timedelta(seconds=float(minutes) * 60)).isoformat()
    return {"id": run["id"], "no": run.get("no"), "started_at": run["started_at"], "finished_at": run.get("finished_at"),
            "minutes": minutes, "traffic_started_at": traffic_start, "traffic_ends_at": ends_at,
            "stages": st.get("stages"), "auto_stop": st.get("auto_stop"), "hint": st.get("hint"),
            "capture_running": st.get("capture_running"), "jobs": jobs}


# --- hub -------------------------------------------------------------------------------
class Hub:
    def __init__(self, cfg: dict[str, Any], controller: Callable[[], Any]):
        self.cfg, self.controller = cfg, controller
        self.snapshot: dict[str, Any] = {}
        self.version = 0
        self.clients = 0
        self._due: dict[str, float] = {}
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def _parts(self) -> dict[str, Callable[[], Any]]:
        cfg = self.cfg
        from live import capture as cap

        def metrics():
            out = queries.metrics(cfg)
            return {k: out.get(k) for k in ("total_flows", "benign_flows", "malicious_flows", "flows_by_class",
                                            "flow_bursts", "active_decoys", "detection_latency_s", "malicious_rate",
                                            "packets_captured", "captures", "current_window_s")}

        def capture():
            s = cap.read_state(cfg)
            return {"running": bool(s.get("running")), "window_s": s.get("current_window_s"),
                    "windows": s.get("windows"), "started_at": s.get("started_at"), "interface": s.get("interface")}

        def deception():
            return deception_lite(self.controller(), cfg)

        def topo():
            engs = []
            try:
                engs = [e for e in self.controller().engagement_details(10)["engagements"] if e["state"] == "active"]
            except Exception:  # noqa: BLE001
                pass
            return topology(cfg, engs)

        def health():
            from live import system
            from live_api import controller, predictor
            h = system.health(cfg, predictor_factory=predictor, controller=controller)
            return {"status": h.get("status"), "components": [{"component": c["component"], "status": c["status"],
                                                               "detail": c.get("detail")} for c in h["components"]]}
        return {"metrics": metrics, "threats": lambda: queries.threat_counter(cfg), "capture": capture,
                "topology": topo, "events": lambda: queries.recent_events(14, cfg), "deception": deception,
                "run": lambda: run_lite(cfg), "activity": lambda: queries.activity(10, 10, cfg), "health": health}

    def _loop(self) -> None:
        parts = self._parts()
        while True:
            with self._lock:
                if self.clients <= 0:
                    self._thread = None
                    return
            now = time.monotonic()
            changed = False
            for name, fn in parts.items():
                if now < self._due.get(name, 0):
                    continue
                self._due[name] = now + INTERVALS[name]
                try:
                    val = fn()
                    err = None
                except Exception as e:  # noqa: BLE001 - one broken part must not stop the stream
                    val, err = None, str(e)[:200]
                    log.debug("stream part %s failed: %s", name, e)
                self.snapshot[name] = val
                self.snapshot.setdefault("errors", {})[name] = err
                changed = True
            if changed:
                self.snapshot["at"] = _now()
                self.version += 1
            time.sleep(0.25)

    def subscribe(self) -> None:
        with self._lock:
            self.clients += 1
            if self._thread is None:
                self._due.clear()
                self._thread = threading.Thread(target=self._loop, name="stream-hub", daemon=True)
                self._thread.start()

    def unsubscribe(self) -> None:
        with self._lock:
            self.clients -= 1


_HUB: dict[str, Hub] = {}


def init(cfg: dict[str, Any], controller: Callable[[], Any]) -> None:
    _HUB["hub"] = Hub(cfg, controller)
    try:
        from live import selfupdate
        selfupdate.start_auto(cfg)
    except Exception:  # noqa: BLE001
        log.warning("self-update not started", exc_info=True)


@router.get("/api/stream")
async def stream(request: Request):
    hub = _HUB["hub"]
    hub.subscribe()

    async def gen():
        seen = -1
        last_send = 0.0
        try:
            yield "retry: 2000\n\n"
            while not await request.is_disconnected():
                if hub.version != seen and hub.snapshot:
                    seen = hub.version
                    last_send = time.monotonic()
                    yield f"data: {json.dumps(hub.snapshot, default=str, separators=(',', ':'))}\n\n"
                elif time.monotonic() - last_send > 15:
                    last_send = time.monotonic()
                    yield ": keep-alive\n\n"
                await asyncio.sleep(0.25)
        finally:
            hub.unsubscribe()
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/api/live/topology")
def live_topology():
    hub = _HUB["hub"]
    engs = []
    try:
        engs = [e for e in hub.controller().engagement_details(10)["engagements"] if e["state"] == "active"]
    except Exception:  # noqa: BLE001
        pass
    return topology(hub.cfg, engs)


@router.get("/api/pipeline/runs")
def pipeline_runs(page: int = Query(1, ge=1, le=1000), size: int = Query(10, ge=1, le=50)):
    """Past runs, newest first, one page at a time."""
    from live import pipeline
    return pipeline.run_history(page, size, _HUB["hub"].cfg)


@router.get("/api/pipeline/run-summary")
def pipeline_run_summary(run: str | None = Query(None, max_length=64, pattern=r"^[#A-Za-z0-9._-]+$")):
    """One run (by number, e.g. 12, or id) in the same shape the stream uses for the current run."""
    out = run_lite(_HUB["hub"].cfg, run)
    if out is None or (run and str(out.get("no")) != run.lstrip("#") and out["id"] != run):
        raise HTTPException(404, f"run {run} not found")
    return out


@router.get("/api/deception/history")
def deception_history(page: int = Query(1, ge=1, le=1000), size: int = Query(8, ge=1, le=50),
                      run: str | None = Query(None, max_length=64, pattern=r"^[#A-Za-z0-9._-]+$")):
    """Every engagement (active and released), newest first, one page at a time. With `run`,
    only the attackers of that run."""
    hub = _HUB["hub"]
    ctl = hub.controller()
    since = until = None
    if run:
        from live import pipeline
        r = pipeline.find_run(run, hub.cfg)
        if r is None:
            raise HTTPException(404, f"run {run} not found")
        since = r["started_at"]
        if r.get("finished_at"):
            until = (datetime.fromisoformat(r["finished_at"]) + timedelta(seconds=60)).isoformat()
    total = len(ctl.engagements(100000, 0, since, until))
    engs = ctl.engagement_details(size, (page - 1) * size, since, until)["engagements"]   # only this page is counted
    rows = _eng_rows(engs, hub.cfg)
    if run:
        rows = [e for e in rows if e["run_no"] in (None, r.get("no"))]
    return {"page": page, "size": size, "total": total, "pages": max(1, -(-total // size)), "rows": rows}


@router.get("/api/system/update")
def system_update_status(refresh: bool = False):
    """Is a newer dashboard image published? (inside the cluster only)"""
    from live import selfupdate
    return selfupdate.status(_HUB["hub"].cfg, refresh)


class UpdateRequest(BaseModel):
    auto: bool | None = None
    apply: bool = False


@router.post("/api/system/update")
def system_update(req: UpdateRequest):
    from live import selfupdate
    cfg = _HUB["hub"].cfg
    if req.auto is not None:
        selfupdate.set_auto(req.auto, cfg)
    if req.apply:
        try:
            return selfupdate.apply(cfg)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(409, str(e)[:300])
    return selfupdate.status(cfg)
