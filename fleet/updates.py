"""In-app updates (docs/deployment.md, "Updates"): the web app only asks; deploy/update.sh does the work.

The app runs as an unprivileged user and must not download code or restart itself, so a superuser's click writes a
request file into ``UPDATE_DIR``. A systemd path unit (deploy/systemd/opnmanager-update.path) sees it and runs
``update.sh run-request``, which fetches from GitHub, waits for the job worker to finish its current device job, backs
up the database, installs the new release beside the old one, migrates, switches over and restarts, rolling back by
itself if anything fails. It reports progress in ``status.json`` and ``log`` in the same folder, which the Updates page
reads. The format is shared with deploy/update.sh; change both together.
"""

import json
import os
import re
from pathlib import Path

from django.conf import settings

ACTIONS = {"check", "apply", "rollback"}
SHA = re.compile(r"[0-9a-f]{7,40}")
LOG_TAIL = 20000


class UpdateError(Exception):
    pass


def revision() -> dict:
    """What this copy of the code is: REVISION.json written by update.sh (or a container build), else unknown."""
    try:
        data = json.loads((Path(settings.BASE_DIR) / "REVISION.json").read_text())
        return {"sha": str(data.get("sha", ""))[:40], "ref": str(data.get("ref", "")), "built_at": data.get("built_at")}
    except (OSError, ValueError, AttributeError):
        return {"sha": "", "ref": "", "built_at": None}


def mode() -> str:
    """``container`` (update by pulling an image), ``on`` (self-update set up), or ``off``."""
    if settings.IN_CONTAINER:
        return "container"
    if settings.SELF_UPDATE and settings.UPDATE_DIR:
        return "on"
    return "off"


def _dir() -> Path:
    if mode() != "on":
        raise UpdateError("Updating from this page is turned off (OPNMANAGER_SELF_UPDATE); nothing was requested.")
    return Path(settings.UPDATE_DIR)


def _read_json(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def status() -> dict:
    out = {"mode": mode(), "revision": revision(), "status": None, "request": None, "log": ""}
    if out["mode"] != "on":
        return out
    d = Path(settings.UPDATE_DIR)
    out["status"] = _read_json(d / "status.json")
    out["request"] = _read_json(d / "request.json")
    try:
        with open(d / "log", "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - LOG_TAIL))
            out["log"] = f.read().decode("utf-8", errors="replace")
    except OSError:
        pass
    return out


def busy(state: dict) -> bool:
    """True while update.sh is working or a request is waiting for it."""
    return bool(state.get("request")) or (state.get("status") or {}).get("state") in ("running", "checking")


def request(action: str, sha: str = "", user=None) -> dict:
    """Ask update.sh to ``check`` for updates, ``apply`` the commit ``sha`` or ``rollback`` to the previous release."""
    if action not in ACTIONS:
        raise UpdateError("Unknown update action; nothing was requested.")
    if action == "apply" and not SHA.fullmatch(sha or ""):
        raise UpdateError("Choose a version to install; nothing was requested.")
    d = _dir()
    st = _read_json(d / "status.json") or {}
    if st.get("state") in ("running", "checking") or (d / "request.json").exists():
        raise UpdateError("An update task is already in progress. Wait for it to finish, then try again.")
    if action == "rollback" and not st.get("can_rollback"):
        raise UpdateError("There's no earlier version to go back to; nothing was changed.")
    body = {"action": action, "sha": sha if action == "apply" else "", "by": getattr(user, "username", "") or ""}
    d.mkdir(parents=True, exist_ok=True)
    tmp = d / "request.json.tmp"
    tmp.write_text(json.dumps(body))
    # Renamed into place so the path unit never sees half a file.
    tmp.replace(d / "request.json")
    return body
