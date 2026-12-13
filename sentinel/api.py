# SPDX-License-Identifier: Apache-2.0
# K9-AIF Framework
"""K9X Sentinel web API and UI (private: findings describe unpatched gaps).

Everything except /api/health, the sign-in page and its assets needs the
single login from .env (SENTINEL_USER / SENTINEL_PASSWORD): a signed session
cookie from the sign-in page, or HTTP Basic plus an X-Sentinel-Client header
for scripts (see auth.py). No
password set = the UI and API are disabled; the scheduler still runs.

On start: the SQLite store, the daily scheduler, and (when KAFKA_BROKER is
set) the router's HIL reply listener."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import List, Optional

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

from sentinel import activity, auth, catalog, report, runner, store
from sentinel.router.sentinel_router import get_router
from sentinel.settings import (REPO_URL, analysis_model, credentials, demo_credentials, github, hil_detail,
                               hil_overdue_days, kafka_broker, maintenance, run_at)

log = logging.getLogger(__name__)
WEB = Path(__file__).resolve().parent.parent / "web"

app = FastAPI(title="K9X Sentinel", docs_url=None, redoc_url=None, openapi_url=None)
_basic = HTTPBasic(auto_error=False)   # no WWW-Authenticate: never the browser's own popup
SCRIPT_HEADER = "X-Sentinel-Client"     # required with HTTP Basic (scripts: build-run.sh run, curl)


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def current_user(request: Request, basic: Optional[HTTPBasicCredentials] = Depends(_basic)) -> Optional[str]:
    if not credentials()["password"]:
        raise HTTPException(503, "Set SENTINEL_PASSWORD in .env to enable the UI")
    user = auth.verify(request.cookies.get(auth.COOKIE))
    if user:
        return user
    # Basic auth is for scripts only, and they must say so. A browser that once
    # used the old Basic popup keeps resending those credentials on its own;
    # without this header they would sign it straight back in after Sign out.
    if basic is not None and request.headers.get(SCRIPT_HEADER):
        addr = _client(request)
        if auth.locked(addr):
            raise HTTPException(429, "Too many failed sign-ins; try again in a few minutes")
        if auth.check_password(basic.username, basic.password):
            auth.record_success(addr)
            return basic.username
        auth.record_failure(addr)
    return None


def login(user: Optional[str] = Depends(current_user)) -> str:
    if not user:
        raise HTTPException(401, "Sign in required")
    return user


def admin(user: str = Depends(login)) -> str:
    if auth.role(user) != "admin":
        raise HTTPException(403, "Read-only demo account")
    return user


def viewer(user: str) -> bool:
    return auth.role(user) != "admin"


# ── redaction for viewers ──
# A gap or partial gap in a technique finding describes a weakness that may not be
# fixed yet. Viewers (the demo login) see that it exists, its verdict, severity and
# source, never what it is. Dependency findings are public CVEs and shown in full.
HIDDEN = "Finding under private review"


def sensitive(item: dict) -> bool:
    return item.get("kind") != "dependency" and item.get("verdict") in ("gap", "partial")


def redact_item(item: dict) -> dict:
    if not sensitive(item):
        return item
    out = {k: item.get(k) for k in ("id", "source", "kind", "published", "first_seen", "status", "verdict",
                                    "severity", "updated")}
    out.update(title=HIDDEN, link=None, redacted=True)
    if "assessment" in item:
        a = item.get("assessment") or {}
        out["assessment"] = {"verdict": a.get("verdict"), "severity": a.get("severity"),
                             "framework_version": a.get("framework_version")}
    return out


PAUSE_POLL_S = 5


async def _listen_for_replies() -> None:
    """The HIL reply listener, stopped while Sentinel is paused (settings.maintenance): acting on a decision runs
    governance, which calls Granite Guardian. The bus commits a reply only after it is handled, so a reply that
    arrives during a pause waits in Kafka and is handled when the listener starts again."""
    router = get_router()
    delay = 5
    while True:
        if maintenance()["on"]:
            await asyncio.sleep(PAUSE_POLL_S)
            continue
        listener = asyncio.create_task(router.listen_for_hil_replies())
        while not listener.done() and not maintenance()["on"]:
            await asyncio.wait({listener}, timeout=PAUSE_POLL_S)
        if not listener.done():
            listener.cancel()
            log.info("[Sentinel] paused: HIL reply listener stopped; replies wait in Kafka")
            try:
                await listener
            except (asyncio.CancelledError, Exception):
                pass
            delay = 5
            continue
        exc = listener.exception()
        if exc is not None:
            log.warning("[Sentinel] HIL reply listener stopped (%s); retrying in %ss", exc, delay)
        else:
            delay = 5
        await asyncio.sleep(delay)
        delay = min(delay * 2, 300)


@app.on_event("startup")
async def _startup() -> None:
    store.init()
    get_router()
    runner.start_scheduler()
    if kafka_broker():
        asyncio.create_task(_listen_for_replies())


@app.get("/api/health")
def health():
    """Public: what is running, and which framework catalog the verdicts are judged against."""
    from sentinel.settings import build_info
    out = {"status": "ok", **build_info(), "maintenance": maintenance()}
    try:
        cat = catalog.load()
        out["catalog_framework_version"] = cat.get("framework_version")
        out["catalog_controls"] = len(cat.get("capabilities") or [])
    except Exception as exc:          # the health answer must not fail because the catalog did
        out["catalog_error"] = f"{exc.__class__.__name__}"
    try:
        from importlib.metadata import version as _v
        out["k9_aif_installed"] = _v("k9-aif")
    except Exception:
        out["k9_aif_installed"] = None
    return out


@app.get("/api/status")
def status(user: str = Depends(login)):
    try:
        cat = catalog.load()
        cat_info = {"origin": cat.get("_origin"), "framework_version": cat.get("framework_version"),
                    "capabilities": len(cat["capabilities"]), "known_gaps": len(cat.get("known_gaps", []))}
    except Exception as exc:
        cat_info = {"error": str(exc)[:300]}
    gh = github()
    return {"state": runner.STATE, "maintenance": maintenance(), "schedule": _schedule_view(), "counts": store.counts(), "runs": store.last_runs(10), "catalog": cat_info,
            "settings": {"provider": "Ollama", "guardian_model": get_router().config["governance"]["guardian"]["model"],
                         "model": analysis_model(), "run_at": run_at(), "hil": bool(kafka_broker()),
                         "hil_detail": hil_detail(), "github_mode": gh["mode"], "github_repo": gh["repo"],
                         "github_token": bool(gh["token"])},
            "database": {**store.backend(), "where": "hidden"} if viewer(user) else store.backend(),
            "by_source": store.source_counts(),
            "sources": [{"id": src["id"], "name": src.get("name", src["id"]), "kind": src["kind"], "url": src["url"],
                 "prefilter": bool(src.get("prefilter"))} for src in get_router().config["sentinel"]["sources"]],
            "repo": REPO_URL}


@app.get("/api/items")
def items(status: Optional[str] = None, verdict: Optional[str] = None, source: Optional[str] = None,
          limit: int = 200, user: str = Depends(login)):
    rows = store.list_items(status=status, verdict=verdict, source=source, limit=max(1, min(limit, 1000)))
    return [redact_item(r) for r in rows] if viewer(user) else rows


@app.get("/api/items/{item_id}")
def item(item_id: int, user: str = Depends(login)):
    found = store.get_item(item_id)
    if not found:
        raise HTTPException(404, "not found")
    return redact_item(found) if viewer(user) else found


@app.get("/api/activity")
def live(since: int = 0, user: str = Depends(login)):
    events = activity.since(since)
    if viewer(user):   # item titles and analyses never reach a viewer, even mid-run
        generic = {"screen": "screening an item with Shield + Guardian", "compare": "comparing an item with the catalog",
                   "triage": "triage", "hil": "a finding was sent for human review", "decision": "a reviewer decided"}
        events = [{**e, "msg": (e["msg"].split(" · controls")[0] if e["msg"].startswith("verdict:") else generic[e["stage"]])}
                  if e["stage"] in generic else e for e in events]
    return {"running": runner.STATE["running"], "phase": runner.STATE["phase"],
            "current": activity.current(), "events": events}


@app.get("/api/me")
def me(user: str = Depends(login)):
    return {"user": user, "role": auth.role(user)}


@app.get("/api/public")
def public_info():
    """For the sign-in page: the demo login, when one is enabled."""
    demo = demo_credentials()
    return {"demo": {"user": demo["user"], "password": demo["password"]} if demo["password"] else None,
            "sources": [{"id": src["id"], "name": src.get("name", src["id"]), "kind": src["kind"], "url": src["url"],
                 "prefilter": bool(src.get("prefilter"))} for src in get_router().config["sentinel"]["sources"]]}


@app.get("/api/items/{item_id}/audit")
def item_audit(item_id: int, user: str = Depends(login)):
    if viewer(user) and sensitive(store.get_item(item_id) or {}):
        return []
    return store.item_audit(item_id)


@app.get("/api/hil")
def hil_history(user: str = Depends(login)):
    cases = store.hil_history(hil_overdue_days())
    if viewer(user):
        cases = [{**c, "title": HIDDEN, "link": None, "comment": None, "redacted": True} if sensitive(c) else c
                 for c in cases]
    return {"overdue_days": hil_overdue_days(), "cases": cases}


@app.get("/api/audit/verify")
def audit_verify(_: str = Depends(login)):
    return store.verify_chain()


@app.get("/api/audit.csv")
def audit_csv(request: Request, user: str = Depends(admin)):
    import csv
    import io
    import json as _json
    from datetime import datetime, timezone
    store.audit("audit_exported", actor=user, address=_client(request))

    def rows():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "time_utc", "run_id", "item_id", "event", "actor", "detail", "prev_hash", "hash"])
        for e in store.audit_events():
            w.writerow([e["id"], datetime.fromtimestamp(e["ts"], timezone.utc).isoformat(timespec="seconds"),
                        e["run_id"], e["item_id"], e["event"], e["actor"],
                        _json.dumps(e["detail"], sort_keys=True), e["prev_hash"], e["hash"]])
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate()
    return StreamingResponse(rows(), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="k9x-sentinel-audit.csv"'})


@app.post("/api/run/stop")
def stop_run(request: Request, user: str = Depends(admin)):
    if not runner.STATE["running"]:
        raise HTTPException(409, "no run in progress")
    activity.request_stop()
    store.audit("run_stop_requested", actor=user, address=_client(request))
    activity.emit("run", f"Stop requested by {user}: the current item finishes, then the run stops", "warn")
    return {"status": "stopping"}


def _schedule_view() -> dict:
    import time as _time
    s = runner.schedule()
    return {**s, "timezone": _time.tzname[_time.daylight and _time.localtime().tm_isdst] or "local",
            "next_run": runner.STATE.get("next_run")}


@app.get("/api/schedule")
def get_schedule(_: str = Depends(login)):
    return _schedule_view()


class Schedule(BaseModel):
    enabled: bool = True
    time: str = "06:00"


@app.put("/api/schedule")
def put_schedule(body: Schedule, request: Request, user: str = Depends(admin)):
    if not runner.valid_hhmm(body.time):
        raise HTTPException(400, "time must be HH:MM (24-hour), e.g. 06:00")
    before = runner.schedule()
    store.set_setting("schedule", {"enabled": body.enabled, "time": body.time}, user)
    store.audit("schedule_changed", actor=user, address=_client(request),
                before={k: before[k] for k in ("enabled", "time")}, after={"enabled": body.enabled, "time": body.time})
    nxt = runner.next_run_after(__import__("datetime").datetime.now(), body.time) if body.enabled else None
    runner.STATE["next_run"] = nxt.isoformat(timespec="minutes") if nxt else None
    return _schedule_view()


@app.get("/api/runs/{run_id}/report.html")
def run_report(run_id: int, download: bool = False, user: str = Depends(login)):
    try:
        version = catalog.load().get("framework_version")
    except Exception:
        version = None
    page = report.build(run_id, viewer(user), sensitive, {
        "model": analysis_model(), "framework_version": version,
        "guardian_model": get_router().config["governance"]["guardian"]["model"]})
    if page is None:
        raise HTTPException(404, "no such run")
    headers = {"Cache-Control": "no-store"}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="k9x-sentinel-run-{run_id}.html"'
    return HTMLResponse(page, headers=headers)


class Requeue(BaseModel):
    days: int = 90


@app.post("/api/baseline/requeue")
def requeue(body: Requeue, request: Request, user: str = Depends(admin)):
    days = max(1, min(int(body.days), 730))
    n = store.requeue_baseline(days)
    store.audit("baseline_requeued", actor=user, address=_client(request), days=days, items=n)
    return {"requeued": n, "days": days}


@app.post("/api/items/{item_id}/retry")
def retry_item(item_id: int, request: Request, user: str = Depends(admin)):
    """A failed finding goes through assessment again on the next run (for example after a fix)."""
    if not store.retry_failed(item_id):
        raise HTTPException(409, "only a failed or errored finding can be retried")
    store.audit("retry_requested", item_id, actor=user, address=_client(request))
    return {"item_id": item_id, "status": "new"}


class RunRequest(BaseModel):
    sources: List[str] = []


@app.post("/api/run")
def run(body: RunRequest, request: Request, user: str = Depends(admin)):
    m = maintenance()
    if m["on"]:
        raise HTTPException(503, f"{m['label']}: {m['message']}")
    store.audit("run_requested", actor=user, address=_client(request), sources=body.sources or "all")
    if not runner.run_in_background(body.sources or None):
        raise HTTPException(409, "a run is already in progress")
    return {"status": "started"}


class SignIn(BaseModel):
    username: str
    password: str


@app.post("/api/login")
def sign_in(body: SignIn, request: Request):
    if not credentials()["password"]:
        raise HTTPException(503, "Set SENTINEL_PASSWORD in .env to enable the UI")
    addr = _client(request)
    wait = auth.locked(addr)
    if wait:
        raise HTTPException(429, f"Too many failed sign-ins. Try again in {int(wait) // 60 + 1} min.")
    if not auth.check_password(body.username.strip(), body.password):
        auth.record_failure(addr)
        store.audit("sign_in_failed", actor=body.username.strip()[:100] or "?", address=addr)
        raise HTTPException(401, "Wrong username or password")
    auth.record_success(addr)
    store.audit("signed_in", actor=body.username.strip(), address=addr, role=auth.role(body.username.strip()))
    resp = JSONResponse({"ok": True})
    resp.set_cookie(auth.COOKIE, auth.issue(body.username.strip()), max_age=auth.TTL_S, httponly=True,
                    samesite="lax", secure=request.url.scheme == "https", path="/")
    return resp


@app.post("/api/logout")
def sign_out(request: Request):
    user = auth.verify(request.cookies.get(auth.COOKIE))
    if user:
        store.audit("signed_out", actor=user, address=_client(request))
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(auth.COOKIE, path="/")
    return resp


# The app and the sign-in page live at different URLs and are never cached.
# (One URL serving either page let the browser show a cached copy of the wrong
# one: the sign-in page after signing in, and after Sign out the app, whose 401s
# sent it back to "/" in an endless loop.)
NO_STORE = {"Cache-Control": "no-store", "Vary": "Cookie"}


@app.get("/")
def index(user: Optional[str] = Depends(current_user)):
    if not user:
        return RedirectResponse("/login", status_code=303, headers=NO_STORE)
    return FileResponse(WEB / "index.html", headers=NO_STORE)


@app.get("/login")
def login_page(user: Optional[str] = Depends(current_user)):
    if user:
        return RedirectResponse("/", status_code=303, headers=NO_STORE)
    return FileResponse(WEB / "login.html", headers=NO_STORE)


@app.get("/about")
def about():
    return FileResponse(WEB / "about.html")


@app.get("/logo.svg")
def logo():
    return FileResponse(WEB / "logo.svg", media_type="image/svg+xml")


@app.get("/architecture.svg")
def architecture():
    return FileResponse(WEB / "architecture.svg", media_type="image/svg+xml")


@app.get("/architecture-grey.svg")
def architecture_grey():
    """The same architecture in shades of grey for the landing page (each lane keeps a hint of its colour)."""
    return FileResponse(WEB / "architecture-grey.svg", media_type="image/svg+xml")


@app.get("/sentinel-watch.jpg")
def watch_image():
    """The landing page's hero image (public, like the logo)."""
    return FileResponse(WEB / "sentinel-watch.jpg", media_type="image/jpeg")
