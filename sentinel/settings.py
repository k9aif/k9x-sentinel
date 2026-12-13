# SPDX-License-Identifier: Apache-2.0
# K9-AIF Framework
"""Configuration for K9X Sentinel.

`.env` says *where* and *which* (Ollama host, models, Kafka, GitHub);
`config.yaml` says *how* (sources, triage thresholds). `config.yaml` is read
through the framework's `load_yaml`, which expands ``${VAR:-default}``."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List

from dotenv import load_dotenv

from k9_aif_abb.k9_utils.config_loader import load_yaml

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def _unquote_env() -> None:
    """`podman run --env-file` passes values literally, quotes included
    (POSTGRES_PASSWORD='x' arrives as "'x'"), while python-dotenv (./run.sh)
    strips them. Strip one pair of matching surrounding quotes so the same
    .env works both ways."""
    for key, value in list(os.environ.items()):
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            os.environ[key] = value[1:-1]


_unquote_env()

SEVERITIES = ["low", "medium", "high", "critical"]
REPO_URL = "https://github.com/k9aif/k9x-sentinel"


def load_config() -> Dict[str, Any]:
    cfg = load_yaml(ROOT / "config.yaml")
    # Granite Guardian is mandatory here: whatever config.yaml says, it is on
    # and fails closed.
    guardian = cfg.setdefault("governance", {}).setdefault("guardian", {})
    guardian["enabled"] = True
    guardian["on_unavailable"] = "fail_closed"
    guardian.setdefault("model", "granite4.1-guardian:8b")
    cfg.setdefault("ollama", {})["base_url"] = ollama_base_url()
    hil = cfg.setdefault("hil", {})
    hil["db_path"] = str(_under_root(hil.get("db_path") or "./runtime/hil_pending.db"))
    Path(hil["db_path"]).parent.mkdir(parents=True, exist_ok=True)
    cfg["inference"] = inference_config()
    return cfg


def _under_root(path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else ROOT / p


def ollama_base_url() -> str:
    return os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")


def analysis_model() -> str:
    return os.environ.get("SENTINEL_MODEL", "qwen3.8:27b").strip()


def inference_config() -> Dict[str, Any]:
    """One catalog entry: the analysis model, for every agent call."""
    return {
        "router": {
            "type": "k9_model_router",
            "default_model": "analyst",
            "learning": {"enabled": False},
            "persistence": {"enabled": True, "provider": "sqlite",
                            "sqlite": {"db_path": str(ROOT / "runtime" / "k9_model_router.db")}},
        },
        "llm_factory": {
            "backend": "ollama", "provider": "ollama", "base_url": ollama_base_url(),
            # num_ctx: the article plus the capability catalog does not fit Ollama's default 4096.
            # think: off; hidden reasoning makes every answer far slower and adds nothing to a JSON verdict.
            # timeout: honoured by k9-aif >= 1.14.1 (120 s before).
            "models": {"analyst": {"model": analysis_model(), "temperature": 0.1, "max_tokens": 4096,
                                   "num_ctx": int(os.environ.get("SENTINEL_NUM_CTX", "16384")),
                                   "think": False,
                                   "timeout": int(os.environ.get("SENTINEL_LLM_TIMEOUT_S", "600"))}},
        },
        "model_catalog": {
            "default_model": "analyst",
            "models": {"analyst": {"provider": "ollama", "llm_ref": "analyst",
                                   "capabilities": ["analysis", "reasoning", "general"]}},
        },
    }


_MAINTENANCE_DEFAULT = ("Sentinel is paused for maintenance. Findings and reports remain available; "
                        "new runs and review decisions resume when maintenance ends.")
_PAUSED_DEFAULT = ("Sentinel is temporarily paused. Findings and reports remain available; "
                   "new runs and review decisions resume shortly.")


def pause_file() -> Path:
    """The pause flag: `ubuntu/build-run.sh pause` creates it in the runtime volume, `resume` deletes it.
    Checked on every call, so pausing and resuming need no restart."""
    return _under_root(os.environ.get("SENTINEL_PAUSE_FILE", "./runtime/PAUSED"))


def maintenance() -> Dict[str, Any]:
    """Two ways to stop everything that calls a model (scheduled runs, Run now, and acting on HIL decisions,
    whose governance calls Granite Guardian) while every page stays up with a banner:
    - the pause file (`build-run.sh pause [message]`), checked on each call: "Temporarily paused", its text as the
      message if it has any;
    - `SENTINEL_MAINTENANCE=on` (.env, set when the container starts): "Maintenance",
      `SENTINEL_MAINTENANCE_MESSAGE` overrides the text.
    Decisions are not lost: the reply listener stops, and Kafka keeps each reply until it is handled."""
    f = pause_file()
    if f.exists():
        try:
            text = f.read_text(encoding="utf-8").strip()
        except OSError:
            text = ""
        return {"on": True, "label": "Temporarily paused", "message": text or _PAUSED_DEFAULT}
    on = os.environ.get("SENTINEL_MAINTENANCE", "").strip().lower() in ("1", "on", "true", "yes")
    return {"on": on, "label": "Maintenance",
            "message": os.environ.get("SENTINEL_MAINTENANCE_MESSAGE", "").strip() or _MAINTENANCE_DEFAULT}


def kafka_broker() -> str:
    return os.environ.get("KAFKA_BROKER", "").strip()


def hil_detail() -> str:
    return "full" if os.environ.get("SENTINEL_HIL_DETAIL", "minimal").strip().lower() == "full" else "minimal"


def hil_approvers() -> List[str]:
    """k9x-hil users whose decisions Sentinel acts on (lower-case emails).
    Empty = any decision is accepted (preflight warns)."""
    raw = os.environ.get("SENTINEL_HIL_APPROVERS", "")
    return [a.strip().lower() for a in raw.split(",") if a.strip()]


def hil_overdue_days() -> float:
    """A case waiting longer than this is flagged overdue in HIL History."""
    try:
        return float(os.environ.get("SENTINEL_HIL_OVERDUE_DAYS", "7"))
    except ValueError:
        return 7.0


def public_url() -> str:
    return os.environ.get("SENTINEL_PUBLIC_URL", f"http://localhost:{port()}").rstrip("/")


def port() -> int:
    return int(os.environ.get("SENTINEL_PORT", "8114"))


def run_at() -> str:
    return os.environ.get("SENTINEL_RUN_AT", "06:00").strip()


def github() -> Dict[str, str]:
    mode = os.environ.get("SENTINEL_GITHUB_MODE", "dry_run").strip().lower()
    return {"mode": "live" if mode == "live" else "dry_run",
            "repo": os.environ.get("SENTINEL_GITHUB_REPO", "k9aif/k9-aif-framework").strip(),
            "token": os.environ.get("SENTINEL_GITHUB_TOKEN", "").strip()}


def jira() -> Dict[str, str]:
    """The Jira ticket an approved finding becomes (sentinel/jira_tickets.py). dry_run unless
    SENTINEL_JIRA_MODE=live and the URL, account email, API token and project key are set."""
    mode = os.environ.get("SENTINEL_JIRA_MODE", "dry_run").strip().lower()
    return {"mode": "live" if mode == "live" else "dry_run",
            "url": os.environ.get("SENTINEL_JIRA_URL", "").strip().rstrip("/"),
            "email": os.environ.get("SENTINEL_JIRA_EMAIL", "").strip(),
            "token": os.environ.get("SENTINEL_JIRA_TOKEN", "").strip(),
            "project": os.environ.get("SENTINEL_JIRA_PROJECT", "").strip(),
            "issue_type": os.environ.get("SENTINEL_JIRA_ISSUE_TYPE", "Task").strip() or "Task",
            "assignee": os.environ.get("SENTINEL_JIRA_ASSIGNEE", "").strip()}


def catalog_path() -> str:
    return os.environ.get("SENTINEL_CATALOG_PATH", "").strip()


def credentials() -> Dict[str, str]:
    """The admin login. No password configured = UI disabled (health only)."""
    return {"user": os.environ.get("SENTINEL_USER", "admin"),
            "password": os.environ.get("SENTINEL_PASSWORD", "")}


def demo_credentials() -> Dict[str, str]:
    """Optional read-only viewer (SENTINEL_DEMO_PASSWORD set = enabled). Shown on
    the sign-in page. Never sees an open gap (see api.redact_item)."""
    return {"user": os.environ.get("SENTINEL_DEMO_USER", "demo"),
            "password": os.environ.get("SENTINEL_DEMO_PASSWORD", "")}


def accounts() -> Dict[str, Dict[str, str]]:
    """{user: {password, role}} for every enabled login; role admin | viewer."""
    out: Dict[str, Dict[str, str]] = {}
    demo = demo_credentials()
    if demo["password"]:
        out[demo["user"]] = {"password": demo["password"], "role": "viewer"}
    admin = credentials()
    if admin["password"]:
        out[admin["user"]] = {"password": admin["password"], "role": "admin"}
    return out


def db_mode() -> str:
    """SENTINEL_DB=postgres uses PostgreSQL (POSTGRES_* settings, schema
    SENTINEL_DB_SCHEMA); anything else is a local SQLite file (zero setup)."""
    return "postgres" if os.environ.get("SENTINEL_DB", "sqlite").strip().lower() in ("postgres", "postgresql") else "sqlite"


def postgres() -> Dict[str, Any]:
    return {"host": os.environ.get("POSTGRES_HOST", "localhost"), "port": int(os.environ.get("POSTGRES_PORT", "5432")),
            "user": os.environ.get("POSTGRES_USER", "postgres"), "database": os.environ.get("POSTGRES_DB", "k9x"),
            "schema": db_schema()}


def db_schema() -> str:
    return os.environ.get("SENTINEL_DB_SCHEMA", "k9sentinel").strip() or "k9sentinel"


def database_url() -> str:
    if db_mode() == "postgres":
        from sqlalchemy.engine import URL
        pg = postgres()
        return URL.create("postgresql+psycopg2", username=pg["user"], password=os.environ.get("POSTGRES_PASSWORD", ""),
                          host=pg["host"], port=pg["port"], database=pg["database"]).render_as_string(hide_password=False)
    return f"sqlite:///{db_path()}"


def db_path() -> Path:
    p = _under_root(os.environ.get("SENTINEL_DB_PATH", "./runtime/sentinel.db"))
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def severity_at_least(value: str, floor: str) -> bool:
    try:
        return SEVERITIES.index(value) >= SEVERITIES.index(floor)
    except ValueError:
        return False


def sources(cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    return list(cfg.get("sentinel", {}).get("sources", []))


def build_info() -> Dict[str, str]:
    """What is running: VERSION from the repo; the commit and build date baked into the image by build-run.sh
    (SENTINEL_COMMIT / SENTINEL_BUILT), or read from git when running from a checkout."""
    import subprocess
    version = (ROOT / "VERSION").read_text().strip() if (ROOT / "VERSION").exists() else "dev"
    commit = os.environ.get("SENTINEL_COMMIT", "").strip()
    built = os.environ.get("SENTINEL_BUILT", "").strip()
    if not commit:
        try:
            commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True,
                                    text=True, timeout=3).stdout.strip()
        except Exception:
            commit = ""
    return {"version": version, "commit": commit or "unknown", "built": built or "local run"}
