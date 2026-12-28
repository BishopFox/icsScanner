"""core/schedule.py - recurring passive/discovery scan scheduling.

A small, dependency-free schedule store plus a "run the due ones" runner. The design is deliberately
NOT a long-lived daemon and does NOT edit the user's crontab: schedules live in a JSON file, a runner
(`icsscanner schedule run-due`) executes the ones that are due, and `icsscanner schedule cron` prints a
crontab or systemd-timer snippet the user installs themselves. Nothing here changes the system.

Safety: only ZERO-TRANSMIT discover modes may be scheduled -- `passive` and `sniff`. Active discovery
and any active/destructive/adverse scan are refused, because an unattended recurring run must not emit
probes without the per-run consent gate. Active scheduling waits until that consent story is written
(see ROADMAP.md / lab-notes roadmap-tasks).
"""
from __future__ import annotations

import json
import secrets
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

SCHEMA = "icsscanner-schedules/1"
# The only kinds an unattended schedule may run: the two zero-transmit discover modes.
ALLOWED_KINDS = ("passive", "sniff")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def load_store(path) -> dict:
    """Read the schedule store, or return an empty one. Never raises on a missing file."""
    p = Path(path)
    if not p.exists():
        return {"schema": SCHEMA, "schedules": []}
    data = json.loads(p.read_text(encoding="utf-8"))
    data.setdefault("schema", SCHEMA)
    data.setdefault("schedules", [])
    return data


def save_store(store: dict, path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(store, indent=2) + "\n", encoding="utf-8")


def add_schedule(store: dict, *, name: str, kind: str, interval_minutes: int,
                 args: Optional[list] = None) -> dict:
    """Add a schedule. `kind` must be an allowed zero-transmit discover mode; `args` are the extra
    arguments passed to `icsscanner discover <kind>` (e.g. ["--iface", "eth0", "--duration", "300"]).
    Raises ValueError for a non-allowed kind or a non-positive interval."""
    if kind not in ALLOWED_KINDS:
        raise ValueError(
            f"kind {kind!r} is not schedulable: only zero-transmit modes {ALLOWED_KINDS} may run "
            f"unattended. Active discovery and active/destructive scans need the per-run consent gate.")
    if interval_minutes <= 0:
        raise ValueError("interval_minutes must be positive")
    entry = {
        "id": secrets.token_hex(4),
        "name": name,
        "kind": kind,
        "args": list(args or []),
        "interval_minutes": int(interval_minutes),
        "enabled": True,
        "created": _iso(_now()),
        "last_run": None,
        "last_status": None,
    }
    store["schedules"].append(entry)
    return entry


def remove_schedule(store: dict, sched_id: str) -> bool:
    before = len(store["schedules"])
    store["schedules"] = [s for s in store["schedules"] if s.get("id") != sched_id]
    return len(store["schedules"]) < before


def is_due(entry: dict, now: Optional[datetime] = None) -> bool:
    if not entry.get("enabled"):
        return False
    now = now or _now()
    last = _parse_iso(entry.get("last_run"))
    if last is None:
        return True
    return (now - last).total_seconds() >= entry["interval_minutes"] * 60


def due_schedules(store: dict, now: Optional[datetime] = None) -> list:
    now = now or _now()
    return [s for s in store["schedules"] if is_due(s, now)]


def _default_runner(entry: dict) -> int:
    """Execute one schedule by invoking this package's CLI for the zero-transmit discover mode."""
    if entry["kind"] not in ALLOWED_KINDS:                      # defense in depth; add_schedule guards too
        raise ValueError(f"refusing to run non-allowed kind {entry['kind']!r}")
    repo = Path(__file__).resolve().parent.parent
    argv = [sys.executable, str(repo / "icsscanner.py"), "discover", entry["kind"], *entry.get("args", [])]
    return subprocess.run(argv, cwd=str(repo)).returncode


def run_due(store: dict, *, now: Optional[datetime] = None,
            runner: Optional[Callable[[dict], int]] = None) -> list:
    """Run every due schedule, update last_run/last_status in the store, and return a result list.
    `runner(entry) -> returncode` is injectable for tests; the default shells out to the CLI."""
    now = now or _now()
    runner = runner or _default_runner
    results = []
    for entry in store["schedules"]:
        if not is_due(entry, now):
            continue
        try:
            rc = runner(entry)
            status = "ok" if rc == 0 else f"error(rc {rc})"
        except Exception as e:   # noqa: BLE001 - a failing run must not abort the others
            status = f"error({e})"
        entry["last_run"] = _iso(now)
        entry["last_status"] = status
        results.append({"id": entry["id"], "name": entry["name"], "status": status})
    return results


def cron_snippet(store_path, *, every_minutes: int = 5, python: Optional[str] = None) -> str:
    """Return a crontab line and a systemd timer/service pair that drive `schedule run-due`. The user
    installs whichever they prefer; the tool never writes to crontab or systemd itself."""
    repo = Path(__file__).resolve().parent.parent
    python = python or sys.executable
    store_path = Path(store_path)
    run_cmd = f"{python} {repo / 'icsscanner.py'} schedule run-due --store {store_path}"
    cron = f"*/{every_minutes} * * * * cd {repo} && {run_cmd} >> {repo / 'output' / 'schedule.log'} 2>&1"
    unit = (
        "# ~/.config/systemd/user/icsscanner-schedule.service\n"
        "[Unit]\nDescription=icsScanner run-due passive/discovery schedules\n\n"
        f"[Service]\nType=oneshot\nWorkingDirectory={repo}\nExecStart={run_cmd}\n\n"
        "# ~/.config/systemd/user/icsscanner-schedule.timer\n"
        "[Unit]\nDescription=Run icsScanner schedules periodically\n\n"
        f"[Timer]\nOnBootSec=2min\nOnUnitActiveSec={every_minutes}min\nPersistent=true\n\n"
        "[Install]\nWantedBy=timers.target\n"
        "# then: systemctl --user enable --now icsscanner-schedule.timer"
    )
    return ("cron (crontab -e):\n"
            f"  {cron}\n\n"
            "or a systemd user timer:\n" + unit)


def render_list(store: dict) -> str:
    """One readable block listing the schedules."""
    if not store["schedules"]:
        return "No schedules."
    out = []
    for s in store["schedules"]:
        state = "on " if s.get("enabled") else "off"
        last = s.get("last_run") or "never"
        out.append(f"  [{state}] {s['id']}  {s['name']}  ({s['kind']}, every {s['interval_minutes']}m)  "
                   f"last: {last} {s.get('last_status') or ''}".rstrip())
    return "\n".join(out)
