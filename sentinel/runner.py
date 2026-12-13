# SPDX-License-Identifier: Apache-2.0
# K9-AIF Framework
"""One Sentinel run, and the daily schedule.

A run is the application entry point driving the router: one sentinel.scan,
then one sentinel.assess per item waiting (each its own flow, so each
finding becomes its own HIL case). Only one run at a time."""

from __future__ import annotations

import logging
import threading
import time
from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from sentinel import activity, jira_tickets, store
from sentinel.orchestrators.sentinel_orchestrators import assess_queue
from sentinel.router.sentinel_router import get_router
from sentinel.settings import maintenance, run_at

log = logging.getLogger(__name__)

_RUN_LOCK = threading.Lock()
STATE: Dict[str, Any] = {"running": False, "phase": "", "item": None, "next_run": None}


def run_once(sources: Optional[List[str]] = None) -> Dict[str, Any]:
    if maintenance()["on"]:            # paused: nothing that calls a model runs (settings.maintenance)
        log.info("[Sentinel] maintenance mode: run skipped")
        activity.emit("run", "Run skipped: Sentinel is paused", "warn")
        return {"status": "maintenance"}
    if not _RUN_LOCK.acquire(blocking=False):
        return {"status": "busy"}
    run_id = store.start_run()
    STATE.update(running=True, phase="collecting", item=None)
    activity.clear_stop()
    stats: Dict[str, Any] = {}
    activity.emit("run", f"Run #{run_id} started")
    try:
        router = get_router()
        stats["sources"] = router.route({"event_type": "sentinel.scan", "sources": sources or []})["sources"]
        outcomes: Counter = Counter()
        queue = assess_queue()
        STATE["phase"] = f"assessing {len(queue)}"
        activity.emit("run", f"{len(queue)} item(s) to assess")
        pauses = [float(p) for p in router.config.get("sentinel", {}).get("backend_retry_pauses_s", [60, 120, 300])]
        stopped = False
        stopped_by = None
        for n, item_id in enumerate(queue, 1):
            if activity.stop_requested():
                stopped_by = "admin"
                outcomes["deferred"] += len(queue) - n + 1
                activity.emit("run", f"Stopped by the administrator: {len(queue) - n + 1} item(s) wait for the next run",
                              "warn")
                break
            STATE["item"] = item_id
            STATE["phase"] = f"assessing {n} of {len(queue)}"
            result = router.route({"event_type": "sentinel.assess", "item_id": item_id})
            for wait in pauses:
                if result.get("status") != "backend_unavailable":
                    break
                STATE["phase"] = f"model backend unavailable: retrying item {item_id} in {int(wait)} s"
                activity.emit("run", f"Model backend unavailable: pausing {int(wait)} s, then retrying #{item_id}", "warn")
                if activity.wait(wait):
                    break
                STATE["phase"] = f"assessing {n} of {len(queue)} (retry)"
                result = router.route({"event_type": "sentinel.assess", "item_id": item_id})
            if result.get("status") == "backend_unavailable" and activity.stop_requested():
                stopped_by = "admin"
                outcomes["deferred"] += len(queue) - n + 1
                activity.emit("run", "Stopped by the administrator during a pause", "warn")
                break
            if result.get("status") == "backend_unavailable":
                left = len(queue) - n + 1
                activity.emit("run", f"Model backend still unavailable: stopping; {left} item(s) wait for the next run",
                              "error")
                outcomes["deferred"] += left
                stopped = True
                break
            outcomes[result.get("status", "unknown")] += 1
        stats["assessed"] = dict(outcomes)
        if stopped_by or (activity.stop_requested() and not stats["assessed"]):
            store.finish_run(run_id, "stopped", {**stats, "reason": "stopped by the administrator"})
            activity.emit("run", f"Run #{run_id} stopped", "warn")
            return {"status": "stopped", "run_id": run_id, **stats}
        if stopped:
            store.finish_run(run_id, "stopped", {**stats, "reason": "model backend unavailable"})
            return {"status": "stopped", "run_id": run_id, **stats}
        try:   # the work items: read each approved finding's Jira status back
            stats["tickets"] = jira_tickets.sync()
        except Exception as exc:          # a ticket check must not fail the run; recorded with the run
            log.warning("[Sentinel] Jira status check failed: %s", exc)
            stats["tickets"] = {"error": f"{exc.__class__.__name__}: {exc}"[:200]}
        store.finish_run(run_id, "completed", stats)
        activity.emit("run", "Run #%d completed · %s" % (run_id, ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in outcomes.items()) or "nothing new"), "ok")
        log.info("[Sentinel] run %d completed: %s", run_id, stats)
        return {"status": "completed", "run_id": run_id, **stats}
    except Exception as exc:
        log.exception("[Sentinel] run %d failed", run_id)
        store.finish_run(run_id, "failed", stats, f"{exc.__class__.__name__}: {exc}"[:500])
        activity.emit("run", f"Run #{run_id} failed: {exc}", "error")
        return {"status": "failed", "run_id": run_id, "error": str(exc)}
    finally:
        STATE.update(running=False, phase="", item=None)
        activity.reset_current()
        activity.clear_stop()
        _RUN_LOCK.release()


def schedule() -> Dict[str, Any]:
    """{enabled, time, source}: set from the admin screen, else SENTINEL_RUN_AT."""
    try:
        saved = store.get_setting("schedule")
    except Exception:
        saved = None
    if isinstance(saved, dict) and saved.get("time"):
        return {"enabled": bool(saved.get("enabled", True)), "time": saved["time"], "source": "admin"}
    return {"enabled": True, "time": run_at(), "source": ".env"}


def valid_hhmm(value: str) -> bool:
    try:
        hour, minute = (int(x) for x in str(value).split(":"))
        return 0 <= hour <= 23 and 0 <= minute <= 59 and len(str(value)) == 5
    except ValueError:
        return False


def next_run_after(now: datetime, hhmm: str) -> datetime:
    hour, minute = (int(x) for x in hhmm.split(":"))
    nxt = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return nxt if nxt > now else nxt + timedelta(days=1)


def _loop(stop: threading.Event) -> None:
    """Re-reads the schedule every 30 s, so a change from the admin screen
    applies without a restart."""
    while not stop.is_set():
        sched = schedule()
        if not sched["enabled"]:
            STATE["next_run"] = None
            stop.wait(30)
            continue
        nxt = next_run_after(datetime.now(), sched["time"])
        STATE["next_run"] = nxt.isoformat(timespec="minutes")
        stop.wait(min(30, max(1, (nxt - datetime.now()).total_seconds())))
        if stop.is_set():
            break
        current = schedule()
        if current == sched and datetime.now() >= nxt and not STATE["running"]:
            run_once()


def start_scheduler() -> threading.Event:
    stop = threading.Event()
    threading.Thread(target=_loop, args=(stop,), name="sentinel-scheduler", daemon=True).start()
    return stop


def run_in_background(sources: Optional[List[str]] = None) -> bool:
    if STATE["running"] or maintenance()["on"]:
        return False
    threading.Thread(target=run_once, args=(sources,), name="sentinel-run", daemon=True).start()
    time.sleep(0.05)
    return True
