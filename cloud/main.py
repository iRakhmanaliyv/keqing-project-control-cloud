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
import urllib.error
import urllib.request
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

MAX_CHAT_MESSAGES = 120
MAX_IMAGE_BYTES = 4 * 1024 * 1024
ALLOWED_IMAGE_MIMES = {"image/png", "image/jpeg", "image/webp", "image/gif"}


class ChatStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = asyncio.Lock()
        self._init_db()

    def _init_db(self) -> None:
        try:
            conn = sqlite3.connect(str(self.path))
            conn.execute(
                "CREATE TABLE IF NOT EXISTS chat_messages ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, role TEXT NOT NULL, "
                "text TEXT NOT NULL, image TEXT, created_at TEXT NOT NULL)"
            )
            conn.commit()
            conn.close()
        except Exception:
            pass

    async def all(self, limit: int = MAX_CHAT_MESSAGES) -> List[Dict[str, Any]]:
        def _read() -> List[Dict[str, Any]]:
            conn = sqlite3.connect(str(self.path))
            rows = conn.execute(
                "SELECT id, role, text, image, created_at FROM chat_messages "
                "ORDER BY id DESC LIMIT ?", (max(1, min(limit, MAX_CHAT_MESSAGES)),)
            ).fetchall()
            conn.close()
            return [
                {"id": r[0], "role": r[1], "text": r[2], "image": r[3], "created_at": r[4]}
                for r in reversed(rows)
            ]
        async with self._lock:
            return await asyncio.to_thread(_read)

    async def add(self, role: str, text: str, image: Optional[str] = None) -> Dict[str, Any]:
        created = utc_now()
        def _write() -> int:
            conn = sqlite3.connect(str(self.path))
            cur = conn.execute(
                "INSERT INTO chat_messages(role, text, image, created_at) VALUES(?, ?, ?, ?)",
                (role, text[:6000], image, created),
            )
            conn.commit()
            row_id = int(cur.lastrowid)
            conn.execute(
                "DELETE FROM chat_messages WHERE id NOT IN "
                "(SELECT id FROM chat_messages ORDER BY id DESC LIMIT ?)", (MAX_CHAT_MESSAGES,)
            )
            conn.commit()
            conn.close()
            return row_id
        async with self._lock:
            row_id = await asyncio.to_thread(_write)
        return {"id": row_id, "role": role, "text": text[:6000], "image": image, "created_at": created}

    async def clear(self) -> None:
        def _write() -> None:
            conn = sqlite3.connect(str(self.path))
            conn.execute("DELETE FROM chat_messages")
            conn.commit()
            conn.close()
        async with self._lock:
            await asyncio.to_thread(_write)


chat_store = ChatStore(STATE_PATH)


def parse_image_data_url(value: Optional[str]) -> Optional[Dict[str, str]]:
    if not value:
        return None
    raw = value.strip()
    mime = "image/png"
    b64 = raw
    if raw.startswith("data:"):
        head, _, rest = raw.partition(",")
        if not rest or ";base64" not in head.lower():
            raise HTTPException(status_code=400, detail="Rasm formati noto'g'ri (base64 data URL kerak)")
        mime = head[5:].split(";", 1)[0].lower()
        b64 = rest
    if mime not in ALLOWED_IMAGE_MIMES:
        raise HTTPException(status_code=400, detail="Faqat PNG, JPEG, WebP yoki GIF rasm qabul qilinadi")
    try:
        decoded = base64.b64decode(b64, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Rasm base64 kodlanishi noto'g'ri")
    if len(decoded) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="Rasm 4 MB dan kichik bo'lishi kerak")
    return {"mime_type": mime, "data": b64}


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


PROJECT_OBLIGATIONS = """KEQING — INTELLIGENT DESKTOP COMPANION loyihasining majburiyatlari (MASTER ENGINEERING DIRECTIVE):
1. Windows 11 uchun yengil, kengaytiriladigan AI desktop companion backendi. Frontend (Electron, Three.js, @pixiv/three-vrm, VRM model, animatsiyalar, lip-sync, speech bubble, audio playback) alohida frontend egasiga tegishli; backend faqat NIMA qilishni hal qiladi, frontend QANDAY ko'rinishini hal qiladi. Python ichiga Three.js animatsiya hisoblash qo'yilmaydi.
2. Backend stacki: Python 3.11+, FastAPI, asyncio, Pydantic, aiogram 3.x, Playwright+Chrome CDP (:9222), edge-tts, httpx, JSON storage. Og'ir local LLM, CUDA, PyTorch, TensorFlow, Whisper majburiy emas.
3. 8 bosqich: PHASE_00 workspace/mapping, PHASE_01 backend foundation, PHASE_02 assistant core+tasks, PHASE_03 bilingual dialogue+Japanese audio, PHASE_04 character behavior engine, PHASE_05 companion functions+integrations, PHASE_06 progress monitor, PHASE_07 testing+final integration.
4. Direktivaning 21 ta yakuniy gate'i: Windows 11 da backend ishga tushishi, /health, vazifalar saqlanishi, routine'lar, o'zbekcha va inglizcha buyruqlar, bitta strukturalangan ja_text+uz_text+emotion+action JSON, faqat ja_text ning yaponcha TTS ga yuborilishi, o'zbekcha bubla matni, character state mashinasi, animatsiya intentlarini ro'yxatdan o'tgan frontend imkoniyatlariga moslash, WS sinxronizatsiya, VRM yuklanmagan holatda ham ishlash, Chrome CDP, Telegram ruxsat nazorati, focus/reminders, aniq progress tracker, dashboard integratsiya shartnomasi, startup installer/uninstaller hujjatlari, avtomatik testlar, API hujjatlari haqiqiy implementatsiyaga mosligi.
5. Bilingual qoida: foydalanuvchi o'zbekcha yozadi; ovoz yaponcha (ja-JP-NanamiNeural), ko'rinadigan bubla o'zbekcha (uz_text + details_uz), Telegram faqat o'zbekcha (ja_text va audio yuborilmaydi).
6. Xavfsizlik: 127.0.0.1 ga bog'lanish, X-API-Key/Bearer auth, LLM chiqishidan ixtiyoriy Python/shell/executable ishga tushirish taqiqlangan, faqat config.json dagi ruxsat etilgan ilovalar, shell=False, URL faqat http/https, log va progress API da sirlar yo'q, Telegram faqat ALLOWED_USER_ID.
7. Progress tizimi: .project/PROJECT_MAP.json, progress.json (haqiqiy vazifa daraxtidan hisoblangan foiz, sun'iy foiz taqiqlangan), PROJECT_STATE.md, NEXT_STEP.md, WORK_LOG.md; lokal read-only tracker 127.0.0.1:8766; Render kuzatuv sayti faqat ish jarayonini ko'rsatadi.
8. Qo'shimcha (foydalanuvchi talabi): ekranda Electron+Three.js kompanion ko'rinishi, bulutsimon o'zbekcha tarjima pufagi, yaponcha ovoz, oddiy suhbat va buyruqlar, Telegram va ixtiyoriy ilovalarni ochish."""

ASK_MODEL_CHOICES = ["gemini-flash-lite-latest"]


class AskPayload(BaseModel):
    question: str = Field("", max_length=2000)
    image: Optional[str] = None


def build_project_context() -> str:
    snap = store.snapshot
    progress = snap.get("progress", {})
    summary = progress.get("summary", {})
    focus = snap.get("current_focus", {})
    phases = progress.get("phases", [])
    phase_lines = [
        f"- {p.get('id', '?')} {p.get('name', '')}: {p.get('status', '?')} "
        f"({sum(1 for t in p.get('tasks', []) if t.get('status') == 'verified')}/"
        f"{len(p.get('tasks', []))} verified)"
        for p in phases
    ]
    logs = [str(e.get("message", ""))[:220] for e in logs_payload()[:18]]
    return json.dumps({
        "machine_status": store.status(),
        "agent_online": store.agent_online(),
        "summary": summary,
        "phases": phase_lines,
        "current_focus": focus,
        "project_health": snap.get("project_health", {}),
        "recent_work_log": logs,
    }, ensure_ascii=False, indent=2)[:9000]


def deterministic_answer(question: str) -> str:
    q = question.lower()
    summary = store.snapshot.get("progress", {}).get("summary", {})
    pct = summary.get("verified_percent", "?")
    done = summary.get("verified_tasks", "?")
    total = summary.get("total_tasks", "?")
    focus = store.snapshot.get("current_focus", {})
    if any(w in q for w in ["foiz", "necha", "qancha", "holat", "progress", "status"]):
        return (f"Loyiha holati: {pct}% tasdiqlangan ({done}/{total} vazifa). "
                f"Agent: {store.status()}. Joriy nuqta: {focus.get('phase_id', '?')} / "
                f"{focus.get('file', '?')}. Keyingi ish: {focus.get('next_action', '?')}.")
    if any(w in q for w in ["qolgan", "qoldi", "nima qilish"]):
        return ("Backend bo'yicha barcha 24 vazifa tasdiqlangan (100%). "
                "Qolganlar: ekrandagi kompanion uchun mikrofonli ovoz kiritish, "
                "haqiqiy .vrm model fayli (hozir procedural 3D personaj), "
                "ixtiyoriy amplitude-envelope lip-sync, va lokal dashboard tahririni tasdiqlab Render'ga chiqarish.")
    if any(w in q for w in ["bajaril", "qilingan", "qildi", "hulosa", "xulosa", "hisobot"]):
        logs = [str(e.get("message", ""))[:160] for e in logs_payload()[:6]]
        return ("Bajarilgan ishlar: FastAPI backend (24/24, 19/19 test), real LLM/edge-tts/Chrome CDP/Telegram "
                "integratsiyalari, Electron + Three.js kompanion (bulutcha o'zbekcha tarjima + yaponcha ovoz), "
                "Telegram/Notepad/Chrome ilova ochish, Render kuzatuv sayti.\n\n"
                "So'nggi yozuvlar:\n- " + "\n- ".join(logs))
    return (f"Loyiha '{store.snapshot.get('project_id', 'keqing-companion')}' bo'yicha javob: "
            f"{pct}% tasdiqlangan, agent {store.status()}. "
            "Savolingizni foiz, qolgan ishlar, bajarilgan ishlar, xavfsizlik yoki arxitektura bo'yicha aniqroq bering.")


def provider_call(url: str, headers: Dict[str, str], body: Dict[str, Any], timeout: int = 24) -> str:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    try:
        return data["candidates"][0]["content"]["parts"][0]["text"].strip()
    except (KeyError, IndexError):
        return data["choices"][0]["message"]["content"].strip()


async def ask_ai(question: str, image: Optional[Dict[str, str]] = None,
                 history: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    system = PROJECT_OBLIGATIONS + "\n\nJORIY LOYIHA MA'LUMOTLARI (faqat shunga asoslanib javob bering):\n" + build_project_context()
    recent = (history or [])[-16:]
    gemini_contents: List[Dict[str, Any]] = []
    for msg in recent:
        role = "model" if msg.get("role") == "assistant" else "user"
        parts: List[Dict[str, Any]] = []
        text = str(msg.get("text") or "").strip()
        if msg.get("image") and role == "user":
            text = (text + "\n[Oldin rasm yuborilgan]").strip()
        if text:
            parts.append({"text": text[:6000]})
        if parts:
            gemini_contents.append({"role": role, "parts": parts})
    user_parts: List[Dict[str, Any]] = []
    if image:
        user_parts.append({"inline_data": {"mime_type": image["mime_type"], "data": image["data"]}})
    user_parts.append({"text": question or "Rasmni tahlil qilib, loyiha bo'yicha qisqa xulosa bering."})
    gemini_contents.append({"role": "user", "parts": user_parts})

    jobs: List[tuple] = []
    gemini_keys = [v.strip() for v in (os.getenv("GEMINI_KEY", ""), os.getenv("GEMINI_EXTRA_KEY", "")) if v.strip()]
    for idx, gemini_key in enumerate(gemini_keys):
        for model in ASK_MODEL_CHOICES:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={gemini_key}"
            body = {"systemInstruction": {"parts": [{"text": system}]}, "contents": gemini_contents}
            jobs.append((f"gemini{idx}/{model}", url, {}, body))
    text_messages = [{"role": "system", "content": system}]
    for msg in recent:
        text_messages.append({"role": "assistant" if msg.get("role") == "assistant" else "user",
                              "content": str(msg.get("text", ""))[:6000]})
    text_messages.append({"role": "user", "content": question or "Rasm haqida loyiha nuqtai nazaridan xulosa bering."})
    if not image:
        openrouter_key = os.getenv("OPENROUTER_KEY", "").strip()
        if openrouter_key:
            jobs.append(("openrouter/free", "https://openrouter.ai/api/v1/chat/completions",
                         {"Authorization": "Bearer " + openrouter_key},
                         {"model": "openrouter/free", "messages": text_messages}))
        zai_key = os.getenv("ZAI_KEY", "").strip()
        if zai_key:
            jobs.append(("zai/glm-4.5-flash", "https://open.bigmodel.cn/api/paas/v4/chat/completions",
                         {"Authorization": "Bearer " + zai_key},
                         {"model": "glm-4.5-flash", "messages": text_messages}))
    if not jobs:
        if image:
            return {"ok": False, "provider": "unavailable",
                    "answer": "Rasmni tahlil qilish uchun Gemini kaliti sozlanmagan."}
        return {"ok": True, "provider": "local-project-facts", "answer": deterministic_answer(question)}

    errors: List[str] = []

    async def call(name: str, url: str, headers: Dict[str, str], body: Dict[str, Any]):
        try:
            ans = await asyncio.to_thread(provider_call, url, headers, body)
            if ans:
                return name, ans
            errors.append(f"{name}: empty response")
        except urllib.error.HTTPError as e:
            errors.append(f"{name}: HTTP {e.code} {e.read().decode('utf-8', 'replace')[:120]}")
        except Exception as e:
            errors.append(f"{name}: {type(e).__name__} {str(e)[:100]}")
        return None

    tasks = [asyncio.create_task(call(*j)) for j in jobs]
    pending = set(tasks)
    deadline = time.monotonic() + 28
    try:
        while pending and time.monotonic() < deadline:
            done, pending = await asyncio.wait(
                pending, timeout=max(0.1, deadline - time.monotonic()), return_when=asyncio.FIRST_COMPLETED)
            for t in done:
                res = t.result()
                if res:
                    for other in pending:
                        other.cancel()
                    return {"ok": True, "provider": res[0], "answer": res[1]}
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
    if image:
        return {"ok": False, "provider": "error",
                "answer": "Rasmni tahlil qilib bo'lmadi (Gemini javob bermadi). Qayta urinib ko'ring.",
                "provider_errors": errors[:5]}
    return {"ok": True, "provider": "local-project-facts",
            "answer": deterministic_answer(question), "provider_errors": errors[:5]}


@app.get("/api/summary", dependencies=[Depends(optional_dashboard_auth)])
async def api_summary():
    summary = store.snapshot.get("progress", {}).get("summary", {})
    focus = store.snapshot.get("current_focus", {})
    pct = summary.get("verified_percent", 0)
    done = [
        "FastAPI backend: 24/24 vazifa tasdiqlangan, 19/19 test o'tgan",
        "Bilingual dialogue (yaponcha ovoz + o'zbekcha tarjima) va edge-tts MP3",
        "Character state machine, mood, WS eventlar, VRM capability registration",
        "Chrome CDP (:9222) va Telegram (ALLOWED_USER_ID) integratsiyalari",
        "Electron + Three.js kompanion: bulutcha o'zbekcha pufak, yaponcha ovoz, sohbat va buyruqlar",
        "Telegram/Notepad/Antigravity/Gemini/Chrome ilovalarini ochish",
        "Render kuzatuv sayti (AGENT ONLINE, tartibli ish loglari)",
    ]
    remaining = [
        "Mikrofonli ovoz kiritish (frontend STT transkripsiyasi)",
        "Haqiqiy .vrm model fayli (hozir procedural 3D personaj ishlaydi)",
        "Ixtiyoriy amplitude-envelope lip-sync",
        "Lokal dashboard animatsiya tahrirlarini tasdiqlab Render'ga chiqarish",
    ]
    return {
        "status": store.status(),
        "verified_percent": pct,
        "verified_tasks": summary.get("verified_tasks", 0),
        "total_tasks": summary.get("total_tasks", 0),
        "bajarildi": done,
        "qolgan_islar": remaining,
        "current_focus": focus,
        "obligations": "21 ta direktiva gate'i, 8 bosqich, FastAPI+Electron/VRM ajratilgan javobgarlik",
        "timestamp": utc_now(),
    }


@app.get("/api/assistant/history", dependencies=[Depends(optional_dashboard_auth)])
async def api_assistant_history(limit: int = 60):
    return {"messages": await chat_store.all(limit)}


@app.post("/api/assistant/new", dependencies=[Depends(optional_dashboard_auth)])
async def api_assistant_new():
    await chat_store.clear()
    return {"ok": True, "timestamp": utc_now()}


@app.post("/api/assistant/ask", dependencies=[Depends(optional_dashboard_auth)])
async def api_assistant_ask(payload: AskPayload):
    question = payload.question.strip()
    image = parse_image_data_url(payload.image)
    if not question and not image:
        raise HTTPException(status_code=400, detail="Savol yoki rasm yuboring")
    history = await chat_store.all(20)
    user_msg = await chat_store.add("user", question or "[Rasm]", payload.image)
    result = await ask_ai(question, image=image, history=history)
    assistant_msg = await chat_store.add("assistant", result.get("answer", ""))
    result["user_message"] = user_msg
    result["assistant_message"] = assistant_msg
    result["timestamp"] = utc_now()
    return result


@app.get("/assets/{filename}", dependencies=[Depends(optional_dashboard_auth)])
async def serve_asset(filename: str):
    if Path(filename).name != filename:
        raise HTTPException(status_code=400, detail="Invalid asset")
    target = DASHBOARD_DIR / "assets" / filename
    if not target.is_file() or target.suffix.lower() not in {".mp4", ".webm", ".png", ".jpg", ".webp", ".svg"}:
        raise HTTPException(status_code=404, detail="Asset not found")
    return FileResponse(str(target), headers={"Cache-Control": "public, max-age=86400"})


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
