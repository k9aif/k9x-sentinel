# SPDX-License-Identifier: Apache-2.0
# K9-AIF Framework
"""Paused or in maintenance: nothing that calls a model runs (no scheduled run, no Run now, no HIL decision acted
on), every page shows the banner, and a decision that arrives meanwhile is not lost."""
import asyncio

import pytest
from fastapi.testclient import TestClient

from sentinel import api, runner, settings

SCRIPT = {"X-Sentinel-Client": "test"}
PAGES = ("/login", "/about")


@pytest.fixture
def client(monkeypatch):
    from sentinel import auth
    auth._fails.clear()
    auth._locked.clear()
    monkeypatch.setattr(runner, "start_scheduler", lambda: None)
    monkeypatch.setenv("SENTINEL_PASSWORD", "s3cret")
    with TestClient(api.app) as c:
        yield c


@pytest.fixture
def flag(tmp_path, monkeypatch):
    f = tmp_path / "PAUSED"
    monkeypatch.setenv("SENTINEL_PAUSE_FILE", str(f))
    monkeypatch.setenv("SENTINEL_MAINTENANCE", "off")
    return f


def _no_router(monkeypatch):
    called = []
    monkeypatch.setattr(runner, "get_router", lambda: called.append("router") or (_ for _ in ()).throw(AssertionError))
    return called


def test_env_maintenance_stops_runs(monkeypatch, flag):
    monkeypatch.setenv("SENTINEL_MAINTENANCE", "on")
    monkeypatch.setenv("SENTINEL_MAINTENANCE_MESSAGE", "Back tomorrow.")
    called = _no_router(monkeypatch)
    assert runner.run_once() == {"status": "maintenance"}
    assert runner.run_in_background() is False
    assert called == []
    assert settings.maintenance() == {"on": True, "label": "Maintenance", "message": "Back tomorrow."}


def test_pause_file_pauses_and_resumes_without_restart(client, monkeypatch, flag):
    called = _no_router(monkeypatch)
    flag.write_text("GPU in use for an evaluation; back tomorrow.\n")
    assert runner.run_once() == {"status": "maintenance"} and called == []
    r = client.post("/api/run", json={}, auth=("admin", "s3cret"), headers=SCRIPT)
    assert r.status_code == 503 and "back tomorrow" in r.json()["detail"]
    h = client.get("/api/health").json()["maintenance"]
    assert h == {"on": True, "label": "Temporarily paused", "message": "GPU in use for an evaluation; back tomorrow."}
    st = client.get("/api/status", auth=("admin", "s3cret"), headers=SCRIPT).json()
    assert st["maintenance"]["on"] is True
    flag.write_text("")
    assert "temporarily paused" in client.get("/api/health").json()["maintenance"]["message"]   # empty: default text
    flag.unlink()
    assert client.get("/api/health").json()["maintenance"]["on"] is False


def test_every_page_carries_the_banner(client):
    for path in PAGES:
        page = client.get(path).text
        assert 'id="maint"' in page and "showMaint(h.maintenance)" in page
    main = (api.WEB / "index.html").read_text()
    assert 'id="maint"' in main and "showMaint(s.maintenance)" in main


class _Router:
    """Stands in for the router's HIL reply listener: records when it runs and when it is stopped."""
    def __init__(self):
        self.started = 0
        self.cancelled = 0

    async def listen_for_hil_replies(self):
        self.started += 1
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            self.cancelled += 1
            raise


def test_reply_listener_stops_while_paused_and_starts_again(monkeypatch, flag):
    """A decision is acted on through governance, which calls Granite Guardian: while paused the listener is
    stopped. The bus commits a reply only after it is handled, so a reply that arrives meanwhile waits in Kafka."""
    router = _Router()
    monkeypatch.setattr(api, "get_router", lambda: router)
    monkeypatch.setattr(api, "PAUSE_POLL_S", 0.01)

    async def scenario():
        flag.write_text("")
        task = asyncio.create_task(api._listen_for_replies())
        await asyncio.sleep(0.1)
        assert router.started == 0                      # paused at start: never listens
        flag.unlink()
        await asyncio.sleep(0.1)
        assert router.started == 1 and router.cancelled == 0
        flag.write_text("")
        await asyncio.sleep(0.1)
        assert router.cancelled == 1 and router.started == 1    # paused while listening: stopped
        flag.unlink()
        await asyncio.sleep(0.1)
        assert router.started == 2                      # resumed: listening again
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
