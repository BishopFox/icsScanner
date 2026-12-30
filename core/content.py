"""core/content.py - versioned detection-content pack: build, resolve-at-runtime, install, update.

The check corpus (checks/) and the generated rule packs (Sigma/ESCU/Suricata/Zeek) are the tool's
detection *content*. This module lets that content ship and update independently of the engine:

  resolve_checks_dir()  which checks/ directory a scan should load, so content can live outside the
                        source tree. STRICTLY ADDITIVE: with no override and no installed pack it
                        returns the in-tree checks/, exactly as before.
  build_pack()          package checks/ (+ an optional generated-rules dir) into a versioned tarball
                        with a manifest (used by scripts/build_content_pack.py and the release build).
  install_pack()        extract a pack into the per-user content home and point `current` at it.
  update_from_release() download the latest content pack from the project's GitHub Releases and install
                        it. Public read-only HTTP with a generic User-Agent; no operator data is sent.

A pack holds YAML and rule text only, never code: nothing in it is imported or executed. Extraction
rejects absolute paths and `..` members (no path traversal).
"""
from __future__ import annotations

import hashlib
import json
import os
import tarfile
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

REPO = Path(__file__).resolve().parent.parent
PACK_SCHEMA = "icsscanner-content-pack/1"
# Public repo whose GitHub Releases are expected to carry the content-pack asset that
# `content update` pulls; overridable by env. Until a published release exists there, update finds
# none and leaves the installed pack unchanged.
DEFAULT_RELEASE_REPO = os.environ.get("ICSSCANNER_CONTENT_RELEASES_REPO", "BishopFox/icsScanner")
_UA = "icsscanner-content/1.0"   # generic client id, never the operator's identity


def _content_home() -> Path:
    """Per-user content directory (XDG-aware), where installed packs live."""
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "icsscanner" / "content"


def resolve_checks_dir() -> Path:
    """The checks/ directory a scan should load, in priority order:
      1. $ICSSCANNER_CONTENT_DIR (an installed/unpacked content dir, or its parent)
      2. the per-user installed pack at <content-home>/current
      3. the in-tree checks/ (default; unchanged behavior)
    Only a directory that actually contains checks/ is honored, so a stale/empty override never
    silently yields zero checks -- it falls through to the in-tree corpus."""
    env = os.environ.get("ICSSCANNER_CONTENT_DIR")
    if env:
        p = Path(env)
        for cand in (p / "checks", p):
            if (cand / "candidates").is_dir() or list(cand.glob("*.yaml")):
                return cand
    home = _content_home()
    cur = home / "current" / "checks"
    if cur.is_dir() and list(cur.glob("**/*.yaml")):
        return cur
    # filesystems without symlinks: `current.txt` names the active pack version
    ptr = home / "current.txt"
    if ptr.exists():
        named = home / ptr.read_text(encoding="utf-8").strip() / "checks"
        if named.is_dir() and list(named.glob("**/*.yaml")):
            return named
    return REPO / "checks"


def _sha256_dir(root: Path) -> str:
    """Stable content hash of a directory tree (sorted relative paths + bytes)."""
    h = hashlib.sha256()
    for f in sorted(p for p in root.rglob("*") if p.is_file()):
        h.update(f.relative_to(root).as_posix().encode())
        h.update(f.read_bytes())
    return h.hexdigest()


def build_pack(pack_version: str, out_dir, *, checks_dir=None, rules_dir=None,
               tool_version: str = "") -> Path:
    """Build content-pack-<version>.tar.gz under out_dir, with a manifest.json inside. Bundles the
    checks corpus and, if given, a generated-rules directory. Returns the tarball path."""
    checks_dir = Path(checks_dir or (REPO / "checks"))
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    check_count = len(list(checks_dir.glob("**/*.yaml")))
    manifest = {
        "schema": PACK_SCHEMA,
        "pack_version": pack_version,
        "tool_version": tool_version,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "check_count": check_count,
        "checks_sha256": _sha256_dir(checks_dir),
        "includes_rules": bool(rules_dir),
    }
    tarball = out_dir / f"content-pack-{pack_version}.tar.gz"
    with tempfile.TemporaryDirectory() as td:
        mpath = Path(td) / "manifest.json"
        mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        with tarfile.open(tarball, "w:gz") as tar:
            tar.add(mpath, arcname="manifest.json")
            tar.add(checks_dir, arcname="checks")
            if rules_dir and Path(rules_dir).is_dir():
                tar.add(Path(rules_dir), arcname="rules")
    (out_dir / f"content-pack-{pack_version}.manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return tarball


def _safe_extract(tar: tarfile.TarFile, dest: Path) -> None:
    dest = dest.resolve()
    for m in tar.getmembers():
        target = (dest / m.name).resolve()
        if not str(target).startswith(str(dest) + os.sep) and target != dest:
            raise ValueError(f"unsafe path in pack: {m.name}")
        if m.issym() or m.islnk():
            raise ValueError(f"link member not allowed in pack: {m.name}")
    tar.extractall(dest)   # members vetted above


def install_pack(tarball, home: Optional[Path] = None) -> dict:
    """Extract a content pack into <content-home>/<pack_version> and point `current` at it.
    Returns the pack manifest. Does not execute anything from the pack."""
    tarball = Path(tarball)
    home = home or _content_home()
    home.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        staging = Path(td) / "pack"
        with tarfile.open(tarball, "r:gz") as tar:
            _safe_extract(tar, staging)
        manifest = json.loads((staging / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("schema") != PACK_SCHEMA:
            raise ValueError(f"not an icsScanner content pack: {manifest.get('schema')!r}")
        if not (staging / "checks").is_dir():
            raise ValueError("pack has no checks/ directory")
        version = manifest["pack_version"]
        dest = home / version
        if dest.exists():
            import shutil
            shutil.rmtree(dest)
        staging.rename(dest)
        cur = home / "current"
        if cur.is_symlink() or cur.exists():
            try:
                cur.unlink()
            except IsADirectoryError:
                import shutil
                shutil.rmtree(cur)
        try:
            cur.symlink_to(dest, target_is_directory=True)
        except OSError:
            # filesystems without symlinks (e.g. some Windows mounts): record the pointer in a file.
            (home / "current.txt").write_text(version + "\n", encoding="utf-8")
    return manifest


def update_from_release(repo: str = DEFAULT_RELEASE_REPO, *, token: Optional[str] = None,
                        home: Optional[Path] = None) -> dict:
    """Download the newest content-pack asset from `repo`'s latest GitHub Release and install it.
    Read-only public HTTP with a generic User-Agent. Returns the installed manifest."""
    api = f"https://api.github.com/repos/{repo}/releases/latest"
    headers = {"User-Agent": _UA, "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(api, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        release = json.loads(r.read().decode())
    assets = [a for a in release.get("assets", [])
              if a.get("name", "").startswith("content-pack-") and a["name"].endswith(".tar.gz")]
    if not assets:
        raise ValueError(f"no content-pack-*.tar.gz asset on the latest release of {repo}")
    asset = sorted(assets, key=lambda a: a["name"])[-1]
    with tempfile.TemporaryDirectory() as td:
        dl = Path(td) / asset["name"]
        dreq = urllib.request.Request(asset["browser_download_url"],
                                      headers={"User-Agent": _UA, "Accept": "application/octet-stream"})
        with urllib.request.urlopen(dreq, timeout=120) as r, open(dl, "wb") as fh:
            fh.write(r.read())
        return install_pack(dl, home=home)


def status(home: Optional[Path] = None) -> dict:
    """Describe what content the tool would load right now."""
    active = resolve_checks_dir()
    home = home or _content_home()
    installed = sorted(p.name for p in home.glob("*")
                       if p.is_dir() and p.name != "current") if home.exists() else []
    cur = home / "current"
    current = None
    if cur.is_symlink():
        current = cur.resolve().name
    elif (home / "current.txt").exists():
        current = (home / "current.txt").read_text(encoding="utf-8").strip()
    return {
        "active_checks_dir": str(active),
        "source": ("env-override" if os.environ.get("ICSSCANNER_CONTENT_DIR")
                   else "installed-pack" if current else "in-tree"),
        "installed_packs": installed,
        "current_pack": current,
        "content_home": str(home),
    }
