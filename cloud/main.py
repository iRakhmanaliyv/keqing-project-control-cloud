"""Render-hosted read-only dashboard + authenticated local sync ingestion service."""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import os
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_DIR = PROJECT_ROOT / "dashboard"
STATE_PATH = Path(os.getenv("STATE_DB", str(PROJECT_ROOT / "cloud" / "state.sqlite3")))
HEARTBEAT_TIMEOUT_S = float(os.getenv("HEARTBEAT_TIMEOUT_S", "45"))
MAX_HISTORY = 300
MAX_CHANGES = 100
MAX_TREE_NODES = 1200

SECRET_PATH_PARTS = {
    ".env", ".git", ".venv", "venv", "node_modules", "__pycache__",
    ".pytest_cache", "cache", "secrets", ".ssh",
}
SECRET_NAME_PATTERNS = (
    re.compile(r"^\.env(\.|$)", re.IGNORECASE),
    re.compile(r"(^|_)token(\.|$)", re.IGNORECASE),
    re.compile(r"secret|password|credential|\.pem$|\.key$|\.p12$", re.IGNORECASE),
    re.compile(r"^model\.vrm$", re.IGNORECASE),
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_safe_rel_path(path: str) -> bool:
    if not isinstance(path, str) or not path or len(path) > 260:
        return False
    if "\x00" in path or path.startswith("/") or path.startswith("\\"):
        return False
    if re.match(r"^[A-Za-z]:", path):
        return False
    norm = path.replace("\\", "/")
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return False
    for part in parts:
        low = part.lower()
        if low in SECRET_PATH_PARTS:
            return False
        if any(pat.search(part) for pat in SECRET_NAME_PATTERNS):
            return False
    return True


def sanitize_tree_node(node: Dict[str, Any], depth: int = 0, counter: Optional[List[int]] = None) -> Optional[Dict[str, Any]]:
    if counter is None:
        counter = [0]
    if depth > 10 or counter[0] >= MAX_TREE_NODES or not isinstance(node, dict):
        return None
    counter[0] += 1
    out: Dict[str, Any] = {}
    for key in ("id", "name", "kind", "type", "number", "description", "status", "symbol",
                "file_path", "path", "lines", "line_range", "last_updated", "updated_at",
                "last_completed", "next_action", "task_id", "file_type", "mtime", "size",
                "change_type", "progress", "progress_pct", "verification_state"):
        if key in node and (node[key] is None or isinstance(node[key], (str, int, float, bool))):
            value = node[key]
            if isinstance(value, str):
                if key in ("path", "file_path") and not is_safe_rel_path(value):
                    continue
                out[key] = value[:400]
            else:
                out[key] = value
    if "blocker" in node and isinstance(node["blocker"], (str, type(None))):
        out["blocker"] = node["blocker"]
    for key in ("root", "project"):
        if isinstance(node.get(key), dict):
            out[key] = sanitize_tree_node(node[key], depth + 1, counter)
    for key in ("children", "phases", "modules", "files", "symbols", "classes", "functions", "tasks"):
        raw = node.get(key)
        if isinstance(raw, list):
            cleaned = [sanitize_tree_node(c, depth + 1, counter) for c in raw[:400]]
            cleaned = [c for c in cleaned if c is not None]
            if cleaned:
                out[key] = cleaned
    return out


CHANGE_KEYS = (
    "id", "type", "event", "event_type", "message", "timestamp", "created_at",
    "rel_path", "file_path", "path", "file_type", "mtime", "size", "change_type",
    "git_status", "line_ranges", "symbols", "related_tests", "phase", "phase_id",
    "task_id", "status"
)


def sanitize_change(ev: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(ev, dict):
        return None
    path = ev.get("rel_path") or ev.get("file_path") or ev.get("path")
    if path is not None and not is_safe_rel_path(str(path)):
        return None
    out: Dict[str, Any] = {}
    for key in CHANGE_KEYS:
        if key not in ev:
            continue
        val = ev[key]
        if isinstance(val, str):
            out[key] = val[:400]
        elif isinstance(val, (int, float, bool)) or val is None:
            out[key] = val
        elif isinstance(val, list):
            out[key] = [str(x)[:200] for x in val[:25]]
    if "rel_path" in out and "file_path" not in out:
        out["file_path"] = out["rel_path"]
    if "file_path" in out and "rel_path" not in out:
        out["rel_path"] = out["file_path"]
    if "id" not in out:
        out["id"] = f"change-{utc_now()}-{len(out)}"
    if "timestamp" not in out:
        out["timestamp"] = str(ev.get("created_at") or utc_now())
    if "message" not in out:
        out["message"] = f"{path} {ev.get('change_type') or ev.get('type') or 'changed'}"
    return out


class SnapshotPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")
    project_id: str = Field(default="keqing-companion", max_length=80)
    machine_status: str = Field(default="online", max_length=32)
    timestamp: str = Field(default_factory=utc_now, max_length=64)
    project_tree: Dict[str, Any] = Field(default_factory=dict)
    progress: Dict[str, Any] = Field(default_factory=dict)
    current_focus: Dict[str, Any] = Field(default_factory=dict)
    recent_changes: List[Dict[str, Any]] = Field(default_factory=list, max_length=MAX_CHANGES)
    project_health: Dict[str, Any] = Field(default_factory=dict)


class EventsPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")
    project_id: str = Field(default="keqing-companion", max_length=80)
    machine_status: str = Field(default="online", max_length=32)
    timestamp: str = Field(default_factory=utc_now, max_length=64)
    events: List[Dict[str, Any]] = Field(default_factory=list, max_length=MAX_CHANGES)
    project_tree: Optional[Dict[str, Any]] = None
    progress: Optional[Dict[str, Any]] = None
    current_focus: Optional[Dict[str, Any]] = None
    project_health: Optional[Dict[str, Any]] = None


class HeartbeatPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")
    project_id: str = Field(default="keqing-companion", max_length=80)
    machine_status: str = Field(default="online", max_length=32)
    timestamp: str = Field(default_factory=utc_now, max_length=64)
    project_health: Dict[str, Any] = Field(default_factory=dict)
    full_snapshot: Optional[SnapshotPayload] = None


class StateStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.snapshot: Dict[str, Any] = {
            "project_id": "keqing-companion",
            "machine_status": "unknown",
            "timestamp": None,
            "project_tree": {},
            "progress": {},
            "current_focus": {},
            "recent_changes": [],
            "project_health": {},
            "received_at": None,
        }
        self.history: List[Dict[str, Any]] = []
        self.last_heartbeat: Optional[float] = None
        self.subscribers: Set[asyncio.Queue] = set()
        self._db_lock = asyncio.Lock()
        self._load()

    def _load(self) -> None:
        try:
            if not self.path.exists():
                return
            conn = sqlite3.connect(str(self.path))
            row = conn.execute("SELECT payload FROM state WHERE key = 'latest'").fetchone()
            if row:
                data = json.loads(row[0])
                if isinstance(data.get("snapshot"), dict):
                    self.snapshot = data["snapshot"]
                if isinstance(data.get("history"), list):
                    self.history = data["history"][-MAX_HISTORY:]
                hb = data.get("last_heartbeat")
                if isinstance(hb, (int, float)):
                    self.last_heartbeat = float(hb)
            conn.close()
        except Exception:
            pass

    async def save(self) -> None:
        payload = json.dumps({
            "snapshot": self.snapshot,
            "history": self.history[-MAX_HISTORY:],
            "last_heartbeat": self.last_heartbeat,
        }, ensure_ascii=False)
        async with self._db_lock:
            def _write() -> None:
                conn = sqlite3.connect(str(self.path))
                conn.execute("CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, payload TEXT NOT NULL)")
                conn.execute(
                    "INSERT INTO state(key, payload) VALUES('latest', ?) "
                    "ON CONFLICT(key) DO UPDATE SET payload = excluded.payload",
                    (payload,),
                )
                conn.commit()
                conn.close()
            await asyncio.to_thread(_write)

    def agent_online(self) -> bool:
        if self.last_heartbeat is None:
            return False
        return (time.time() - self.last_heartbeat) <= HEARTBEAT_TIMEOUT_S

    def status(self) -> str:
        if not self.snapshot.get("received_at"):
            return "AWAITING SYNC"
        return "AGENT ONLINE" if self.agent_online() else "AGENT OFFLINE"

    def machine_status(self) -> str:
        if not self.snapshot.get("received_at"):
            return "unknown"
        return "online" if self.agent_online() else "offline"

    async def publish(self, event_name: str, payload: Dict[str, Any]) -> None:
        frame = f"event: {event_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
        for q in list(self.subscribers):
            try:
                q.put_nowait(frame)
            except asyncio.QueueFull:
                pass

    def add_history(self, events: List[Dict[str, Any]]) -> None:
        for ev in events:
            clean = sanitize_change(ev)
            if clean:
                clean.setdefault("type", "sync.event")
                clean.setdefault("timestamp", utc_now())
                self.history.append(clean)
        self.history = self.history[-MAX_HISTORY:]


store = StateStore(STATE_PATH)


def require_sync_token(
    x_sync_token: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
) -> None:
    expected = os.getenv("PROJECT_SYNC_TOKEN", "")
    if not expected:
        raise HTTPException(status_code=503, detail="PROJECT_SYNC_TOKEN not configured")
    supplied = x_sync_token or ""
    if not supplied and authorization and authorization.lower().startswith("bearer "):
        supplied = authorization[7:].strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")


def optional_dashboard_auth(request: Request) -> None:
    password = os.getenv("DASHBOARD_ACCESS_PASSWORD", "")
    if not password:
        return
    auth = request.headers.get("Authorization", "")
    if not auth.lower().startswith("basic "):
        raise HTTPException(status_code=401, detail="Authentication required",
                            headers={"WWW-Authenticate": 'Basic realm="KEQING / PROJECT CONTROL"'})
    try:
        decoded = base64.b64decode(auth[6:]).decode("utf-8")
        user, _, pwd = decoded.partition(":")
        if user != "keqing" or not hmac.compare_digest(pwd, password):
            raise ValueError()
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid credentials",
                            headers={"WWW-Authenticate": 'Basic realm="KEQING / PROJECT CONTROL"'})


def health_payload() -> Dict[str, Any]:
    now = time.time()
    hb = store.last_heartbeat
    return {
        "status": store.status(),
        "service": "keqing-project-control-cloud",
        "read_only": True,
        "machine_status": store.machine_status(),
        "local_agent_online": store.agent_online(),
        "last_heartbeat": datetime.fromtimestamp(hb, timezone.utc).isoformat() if hb else None,
        "last_sync": store.snapshot.get("received_at"),
        "snapshot_timestamp": store.snapshot.get("timestamp"),
        "sync_age_seconds": round(now - hb, 1) if hb else None,
        "heartbeat_timeout_seconds": HEARTBEAT_TIMEOUT_S,
        "project_health": store.snapshot.get("project_health", {}),
        "timestamp": utc_now(),
    }


def logs_payload() -> List[Dict[str, Any]]:
    return list(reversed(store.history[-400:]))


@asynccontextmanager
async def lifespan(app: FastAPI):
    async def watchdog_loop() -> None:
        last_online = None
        while True:
            await asyncio.sleep(5)
            online = store.agent_online()
            if last_online is not None and online != last_online:
                await store.publish("message", {
                    "type": "agent.status.changed",
                    "message": "LOCAL AGENT ONLINE" if online else "LOCAL AGENT OFFLINE",
                    "status": "online" if online else "offline",
                    "timestamp": utc_now(),
                })
            last_online = online

    task = asyncio.create_task(watchdog_loop())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="KEQING / PROJECT CONTROL Cloud", version="1.0.0", lifespan=lifespan)


@app.get("/", dependencies=[Depends(optional_dashboard_auth)])
async def index():
    target = DASHBOARD_DIR / "index.html"
    if not target.exists():
        return JSONResponse({"error": "dashboard_missing"}, status_code=503)
    return FileResponse(str(target), media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-store"})


@app.get("/api/health")
async def api_health():
    return health_payload()


@app.get("/api/progress", dependencies=[Depends(optional_dashboard_auth)])
async def api_progress():
    return store.snapshot.get("progress", {})


@app.get("/api/map", dependencies=[Depends(optional_dashboard_auth)])
async def api_map():
    return store.snapshot.get("project_tree", {})


@app.get("/api/current-focus", dependencies=[Depends(optional_dashboard_auth)])
async def api_current_focus():
    return {
        "timestamp": store.snapshot.get("timestamp") or utc_now(),
        "machine_status": store.machine_status(),
        "current_focus": store.snapshot.get("current_focus", {}),
        "summary": store.snapshot.get("progress", {}).get("summary", {}),
    }


@app.get("/api/logs", dependencies=[Depends(optional_dashboard_auth)])
async def api_logs():
    return logs_payload()


@app.get("/api/events", dependencies=[Depends(optional_dashboard_auth)])
async def api_events(request: Request):
    queue: asyncio.Queue = asyncio.Queue(maxsize=60)
    store.subscribers.add(queue)

    async def stream():
        try:
            yield f"event: message\ndata: {json.dumps({'type': 'cloud.connected', 'message': 'CLOUD CONNECTED', 'timestamp': utc_now()})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    frame = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield frame
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            store.subscribers.discard(queue)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


@app.get("/api/project/tree", dependencies=[Depends(optional_dashboard_auth)])
async def api_project_tree():
    return store.snapshot.get("project_tree", {})


@app.get("/api/project/progress", dependencies=[Depends(optional_dashboard_auth)])
async def api_project_progress():
    return store.snapshot.get("progress", {})


@app.get("/api/project/current-focus", dependencies=[Depends(optional_dashboard_auth)])
async def api_project_current_focus():
    return await api_current_focus()


@app.get("/api/project/changes", dependencies=[Depends(optional_dashboard_auth)])
async def api_project_changes(limit: int = 50):
    return store.snapshot.get("recent_changes", [])[:max(1, min(limit, MAX_CHANGES))]


@app.get("/api/project/history", dependencies=[Depends(optional_dashboard_auth)])
async def api_project_history(limit: int = 100):
    return logs_payload()[:max(1, min(limit, 400))]


@app.post("/api/sync/snapshot", dependencies=[Depends(require_sync_token)])
async def sync_snapshot(payload: SnapshotPayload):
    tree = sanitize_tree_node(payload.project_tree) if payload.project_tree else {}
    changes = [c for c in (sanitize_change(e) for e in payload.recent_changes[:MAX_CHANGES]) if c]
    now = utc_now()
    store.snapshot = {
        "project_id": payload.project_id[:80],
        "machine_status": payload.machine_status[:32],
        "timestamp": payload.timestamp[:64],
        "project_tree": tree or {},
        "progress": payload.progress,
        "current_focus": payload.current_focus,
        "recent_changes": changes,
        "project_health": payload.project_health,
        "received_at": now,
    }
    store.last_heartbeat = time.time()
    store.add_history(changes[-40:])
    await store.save()

    summary = payload.progress.get("summary", {})
    await store.publish("project.progress.updated", {
        "type": "project.progress.updated",
        "message": f"SNAPSHOT SYNCED · {summary.get('verified_percent', '?')}% verified",
        "timestamp": now,
        "summary": summary,
        "phases": payload.progress.get("phases", []),
    })
    if payload.current_focus:
        await store.publish("project.focus.updated", {
            "type": "project.focus.updated",
            "message": "Focus location updated",
            "timestamp": now,
            "current_focus": payload.current_focus,
            "summary": summary,
        })
    return {"ok": True, "received_at": now, "events": len(changes)}


@app.post("/api/sync/events", dependencies=[Depends(require_sync_token)])
async def sync_events(payload: EventsPayload):
    now = utc_now()
    changes = [c for c in (sanitize_change(e) for e in payload.events[:MAX_CHANGES]) if c]
    if payload.project_tree is not None:
        store.snapshot["project_tree"] = sanitize_tree_node(payload.project_tree) or {}
    if payload.progress is not None:
        store.snapshot["progress"] = payload.progress
    if payload.current_focus is not None:
        store.snapshot["current_focus"] = payload.current_focus
    if payload.project_health is not None:
        store.snapshot["project_health"] = payload.project_health
    store.snapshot["machine_status"] = payload.machine_status[:32]
    store.snapshot["timestamp"] = payload.timestamp[:64]
    store.snapshot["received_at"] = now
    store.last_heartbeat = time.time()
    store.snapshot["recent_changes"] = (changes + store.snapshot.get("recent_changes", []))[:MAX_CHANGES]
    store.add_history(changes)
    await store.save()

    for ev in changes[:20]:
        await store.publish("message", {
            "type": ev.get("type") or "project.file.changed",
            "message": ev.get("message") or f"{ev.get('rel_path') or ev.get('file_path')} changed",
            "timestamp": ev.get("timestamp") or now,
            "file_path": ev.get("rel_path") or ev.get("file_path"),
            "symbol": ", ".join(ev.get("symbols", [])) if isinstance(ev.get("symbols"), list) else None,
            "phase": ev.get("phase"),
            "status": ev.get("status"),
            "details": {
                "change_type": ev.get("change_type"),
                "size": ev.get("size"),
                "line_ranges": ev.get("line_ranges"),
                "git_status": ev.get("git_status"),
                "related_tests": ev.get("related_tests"),
            },
        })
    if payload.progress is not None:
        await store.publish("project.progress.updated", {
            "type": "project.progress.updated",
            "message": f"PROGRESS UPDATED · {payload.progress.get('summary', {}).get('verified_percent', '?')}% verified",
            "timestamp": now,
            "summary": payload.progress.get("summary", {}),
            "phases": payload.progress.get("phases", []),
        })
    return {"ok": True, "received_at": now, "events": len(changes)}


@app.post("/api/sync/heartbeat", dependencies=[Depends(require_sync_token)])
async def sync_heartbeat(payload: HeartbeatPayload):
    now = utc_now()
    store.last_heartbeat = time.time()
    store.snapshot["machine_status"] = payload.machine_status[:32]
    if payload.project_health:
        store.snapshot["project_health"] = payload.project_health
    if payload.full_snapshot is not None:
        full = payload.full_snapshot
        store.snapshot["project_tree"] = sanitize_tree_node(full.project_tree) or store.snapshot.get("project_tree", {})
        store.snapshot["progress"] = full.progress
        store.snapshot["current_focus"] = full.current_focus
        store.snapshot["recent_changes"] = [
            c for c in (sanitize_change(e) for e in full.recent_changes[:MAX_CHANGES]) if c
        ]
        store.snapshot["timestamp"] = full.timestamp[:64]
    store.snapshot["received_at"] = now
    await store.save()
    return {"ok": True, "received_at": now, "agent_online": True}
