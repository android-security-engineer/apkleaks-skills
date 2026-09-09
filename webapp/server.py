"""
APKLeaks Web Application Server
================================
Exposes APKLeaks capabilities via two interface modes:

  1. Headless API  (/api/*)  — Agent calls REST endpoints directly; no UI involved.
  2. GUI-control API (/api/ui/*) — Agent drives the browser frontend programmatically.

Both modes run on the same server. The React frontend subscribes to /ws for
real-time scan progress, and mirrors the UI state that /api/ui/* writes.

Run:
    uv run python3 webapp/server.py
    # or:
    python3 webapp/server.py  (after: pip install fastapi uvicorn aiofiles python-multipart)

Default port: 7788  (override with --port)
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import uuid
import argparse
import subprocess
import tempfile
import shutil
from typing import Any, Optional

import uvicorn
from fastapi import FastAPI, UploadFile, File, WebSocket, WebSocketDisconnect, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# ── resolve apkleaks-ai-cli path ─────────────────────────────────────────────
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_CLI = os.path.join(_ROOT, "apkleaks-ai-cli.py")


def _run_cli(*args: str, timeout: int = 300) -> dict:
    """Run a CLI subcommand and return parsed JSON."""
    cmd = [sys.executable, _CLI] + list(args)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=_ROOT)
        return json.loads(r.stdout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Timeout", "error_code": "TIMEOUT"}
    except Exception as e:
        return {"ok": False, "error": str(e), "error_code": "CLI_ERROR"}


# ── in-memory state ───────────────────────────────────────────────────────────
_ui_state: dict[str, Any] = {
    "page": "home",          # current page shown in the frontend
    "upload": None,          # last uploaded file info
    "scan_job": None,        # active or last scan job id
    "results": None,         # last scan results
    "toast": None,           # notification message for the frontend
}
_jobs: dict[str, dict] = {}  # job_id -> job info + result
_ws_clients: set[WebSocket] = set()
_tmp_dir = tempfile.mkdtemp(prefix="apkleaks_webapp_")


async def _broadcast(event: str, data: Any = None) -> None:
    """Send a JSON event to all connected WebSocket clients."""
    msg = json.dumps({"event": event, "data": data, "ts": time.time()})
    dead = set()
    for ws in _ws_clients:
        try:
            await ws.send_text(msg)
        except Exception:
            dead.add(ws)
    _ws_clients.difference_update(dead)


# ── FastAPI app ───────────────────────────────────────────────────────────────
app = FastAPI(
    title="APKLeaks Webapp",
    description="Headless API + GUI-control API for APKLeaks",
    version="1.0.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─────────────────────────────────────────────────────────────────────────────
# WebSocket — real-time UI updates
# ─────────────────────────────────────────────────────────────────────────────
@app.websocket("/ws")
async def ws_endpoint(websocket: WebSocket):
    await websocket.accept()
    _ws_clients.add(websocket)
    # Send current UI state immediately on connect
    await websocket.send_text(json.dumps({"event": "state", "data": _ui_state, "ts": time.time()}))
    try:
        while True:
            await websocket.receive_text()  # keep alive; client may send pings
    except WebSocketDisconnect:
        _ws_clients.discard(websocket)


# ─────────────────────────────────────────────────────────────────────────────
# ── Headless API  (/api/*)
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/api/version")
def api_version():
    """Return APKLeaks version."""
    return _run_cli("version")


@app.get("/api/check")
def api_check(file: Optional[str] = Query(None, description="Optional APK path to validate")):
    """Check prerequisites (jadx, Java). Optionally validate an APK file."""
    args = ["check"]
    if file:
        args += ["-f", file]
    return _run_cli(*args)


@app.get("/api/patterns")
def api_patterns(verbose: bool = Query(False)):
    """List all detection regex patterns."""
    args = ["patterns"]
    if verbose:
        args.append("--verbose")
    return _run_cli(*args)


@app.post("/api/upload")
async def api_upload(file: UploadFile = File(...)):
    """Upload an APK file for scanning. Returns a file_id to use in /api/scan."""
    if not file.filename.endswith(".apk"):
        raise HTTPException(400, "Only .apk files are accepted")
    file_id = str(uuid.uuid4())
    dest = os.path.join(_tmp_dir, f"{file_id}.apk")
    with open(dest, "wb") as f:
        f.write(await file.read())
    info = {"file_id": file_id, "filename": file.filename, "path": dest,
            "size": os.path.getsize(dest), "uploaded_at": time.time()}
    _jobs[file_id] = {"type": "upload", "info": info}
    return {"ok": True, "data": info}


@app.post("/api/info")
async def api_info(file_id: str = Query(..., description="file_id from /api/upload")):
    """Extract APK metadata (package, permissions, activities) without scanning."""
    job = _jobs.get(file_id)
    if not job or "info" not in job:
        raise HTTPException(404, f"file_id not found: {file_id}")
    result = _run_cli("info", "-f", job["info"]["path"])
    return result


class ScanRequest(BaseModel):
    file_id: str
    severity: Optional[str] = None     # critical/high/medium/low/info
    pattern: Optional[str] = None      # regex filter
    json_output: bool = False


@app.post("/api/scan")
async def api_scan(req: ScanRequest, background: bool = Query(False)):
    """
    Scan an APK for secrets and sensitive information.
    Use background=true to run async and poll /api/jobs/{job_id}.
    """
    job = _jobs.get(req.file_id)
    if not job or "info" not in job:
        raise HTTPException(404, f"file_id not found: {req.file_id}")
    apk_path = job["info"]["path"]
    args = ["scan", "-f", apk_path, "--json"]
    if req.severity:
        args += ["-s", req.severity]
    if req.pattern:
        args += ["-p", req.pattern]

    if background:
        job_id = str(uuid.uuid4())
        _jobs[job_id] = {"type": "scan", "status": "running", "file_id": req.file_id, "started_at": time.time()}

        async def _run():
            await _broadcast("scan_started", {"job_id": job_id, "file_id": req.file_id})
            result = await asyncio.get_event_loop().run_in_executor(None, lambda: _run_cli(*args, timeout=300))
            _jobs[job_id].update({"status": "done", "result": result, "finished_at": time.time()})
            await _broadcast("scan_done", {"job_id": job_id, "result": result})

        asyncio.create_task(_run())
        return {"ok": True, "data": {"job_id": job_id, "status": "running"}}

    # Synchronous scan
    result = _run_cli(*args, timeout=300)
    return result


@app.get("/api/jobs/{job_id}")
def api_job_status(job_id: str):
    """Poll a background job status and result."""
    job = _jobs.get(job_id)
    if job is None:
        raise HTTPException(404, f"Job not found: {job_id}")
    return {"ok": True, "data": job}


@app.get("/api/explain/{category}")
def api_explain(category: str):
    """Return impact and remediation for a finding category."""
    return _run_cli("explain", "-c", category)


class RuleAddRequest(BaseModel):
    name: str
    regex: str
    severity: str = "medium"


@app.post("/api/rules/test")
async def api_rule_test(name: str = Query("test_rule"), regex: str = Query(...), sample: str = Query("")):
    """Test a regex pattern against sample text."""
    args = ["rule-test", "-r", regex]
    if sample:
        args += ["-s", sample]
    return _run_cli(*args)


# ─────────────────────────────────────────────────────────────────────────────
# ── GUI-control API  (/api/ui/*)
# Controls what the browser frontend displays / does.
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/api/ui/state")
def ui_get_state():
    """Return the current UI state snapshot (page, active file, scan job, etc.)."""
    return {"ok": True, "data": _ui_state}


class NavigateRequest(BaseModel):
    page: str   # "home" | "scan" | "patterns" | "history" | "rules"


@app.post("/api/ui/navigate")
async def ui_navigate(req: NavigateRequest):
    """Tell the frontend to navigate to a different page."""
    valid = {"home", "scan", "patterns", "history", "rules"}
    if req.page not in valid:
        raise HTTPException(400, f"Unknown page. Valid: {', '.join(sorted(valid))}")
    _ui_state["page"] = req.page
    _ui_state["toast"] = None
    await _broadcast("navigate", {"page": req.page})
    return {"ok": True, "data": {"page": req.page}}


class UploadToUIRequest(BaseModel):
    file_id: str    # must have been uploaded via /api/upload first
    navigate_to_scan: bool = True


@app.post("/api/ui/upload")
async def ui_upload(req: UploadToUIRequest):
    """
    Tell the frontend to display an uploaded APK as the active file.
    Optionally navigate to the scan page automatically.
    """
    job = _jobs.get(req.file_id)
    if not job or "info" not in job:
        raise HTTPException(404, f"file_id not found: {req.file_id}")
    _ui_state["upload"] = job["info"]
    if req.navigate_to_scan:
        _ui_state["page"] = "scan"
    await _broadcast("file_selected", {"file_id": req.file_id, "info": job["info"]})
    return {"ok": True, "data": _ui_state}


class TriggerRequest(BaseModel):
    action: str             # "scan" | "export_json" | "export_csv" | "clear" | "show_results"
    params: dict = {}


@app.post("/api/ui/trigger")
async def ui_trigger(req: TriggerRequest):
    """
    Trigger a UI action.
    - scan: start scanning the currently selected file (params: severity, pattern)
    - export_json / export_csv: download results in the browser
    - clear: reset the scan state
    - show_results: bring the results panel into view
    """
    valid_actions = {"scan", "export_json", "export_csv", "clear", "show_results"}
    if req.action not in valid_actions:
        raise HTTPException(400, f"Unknown action. Valid: {', '.join(sorted(valid_actions))}")

    if req.action == "clear":
        _ui_state.update({"scan_job": None, "results": None, "upload": None})
        await _broadcast("cleared", {})
        return {"ok": True, "data": {"action": "clear"}}

    if req.action == "scan":
        upload = _ui_state.get("upload")
        if not upload:
            raise HTTPException(400, "No file selected. Call /api/ui/upload first.")
        file_id = upload["file_id"]
        job_id = str(uuid.uuid4())
        _jobs[job_id] = {"type": "scan", "status": "running", "file_id": file_id, "started_at": time.time()}
        _ui_state["scan_job"] = job_id
        _ui_state["page"] = "scan"

        apk_path = upload["path"]
        args = ["scan", "-f", apk_path, "--json"]
        if req.params.get("severity"):
            args += ["-s", req.params["severity"]]
        if req.params.get("pattern"):
            args += ["-p", req.params["pattern"]]

        async def _run():
            await _broadcast("scan_started", {"job_id": job_id})
            result = await asyncio.get_event_loop().run_in_executor(None, lambda: _run_cli(*args, timeout=300))
            _jobs[job_id].update({"status": "done", "result": result, "finished_at": time.time()})
            _ui_state["results"] = result
            await _broadcast("scan_done", {"job_id": job_id, "result": result})

        asyncio.create_task(_run())
        return {"ok": True, "data": {"action": "scan", "job_id": job_id, "status": "running"}}

    # Other actions just broadcast to frontend
    await _broadcast("ui_action", {"action": req.action, "params": req.params})
    return {"ok": True, "data": {"action": req.action}}


class ToastRequest(BaseModel):
    message: str
    type: str = "info"   # "info" | "success" | "warning" | "error"
    duration: int = 4000


@app.post("/api/ui/toast")
async def ui_toast(req: ToastRequest):
    """Show a notification toast in the frontend."""
    _ui_state["toast"] = {"message": req.message, "type": req.type, "duration": req.duration}
    await _broadcast("toast", _ui_state["toast"])
    return {"ok": True, "data": _ui_state["toast"]}


# ─────────────────────────────────────────────────────────────────────────────
# Static files — serve React frontend build
# ─────────────────────────────────────────────────────────────────────────────
_frontend_build = os.path.join(_HERE, "dist")
if os.path.isdir(_frontend_build):
    app.mount("/", StaticFiles(directory=_frontend_build, html=True), name="frontend")
else:
    @app.get("/")
    def root():
        return {"message": "APKLeaks webapp running. Frontend not built yet — run: cd webapp && npm install && npm run build"}


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="APKLeaks webapp server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=7788)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()
    print(f"[APKLeaks Webapp] Listening on http://{args.host}:{args.port}")
    print(f"[APKLeaks Webapp] Headless API:    /api/*")
    print(f"[APKLeaks Webapp] GUI-control API: /api/ui/*")
    print(f"[APKLeaks Webapp] WebSocket:       ws://{args.host}:{args.port}/ws")
    print(f"[APKLeaks Webapp] Docs:            http://{args.host}:{args.port}/docs")
    uvicorn.run("server:app", host=args.host, port=args.port, reload=args.reload,
                app_dir=_HERE)
