"""TAXII 2.1 poller — a MAINTAINER-SIDE pre-stage feed adapter, not an operator-runtime client.

This is the network half of the threat-intel lane. It runs on a connected analyst box, polls a
TAXII 2.1 collection, and writes a STIX 2.1 bundle *file*. The operator then loads that file offline
through core/stix_feed.py (the `ICSSCANNER_STIX_BUNDLE` path). The scan path never imports this
module, so the operator-runtime zero-transmit guarantee is untouched -- exactly the posture the
existing csaf_feed/euvd_feed/jvn_feed adapters already follow (they too poll the network on the
maintainer side and stage files for the offline tool). See
lab-notes/threat-intel-taxii-design-note-2026-12-22.md.

Hand-rolled on urllib (house style; no taxii2-client dependency). TAXII 2.1 over plain GET adds only
pagination (`more`/`next`), a content type (`application/taxii+json;version=2.1`), optional auth, and
the `added_after` delta parameter -- all modest. Responses are treated as untrusted data: size-capped,
parsed with stdlib json, never executed.

The bundle is filtered to the object types the offline consumer actually uses (vulnerability,
attack-pattern, the actor/campaign/malware family, and relationship). Indicator / sighting /
observed-data / pattern objects are dropped on purpose -- consuming indicator patterns would drift
toward the producer/matching behaviour the threat-intel scope deliberately excludes.
"""
from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Optional, Union

_TAXII_MEDIA = "application/taxii+json;version=2.1"
_MAX_RESPONSE_BYTES = 64 * 1024 * 1024   # 64 MiB cap on any single untrusted response
_MAX_PAGES_DEFAULT = 100                 # hard stop so a misbehaving `more` loop can't run forever

# Object types the offline consumer (core/stix_feed.py) reads. Everything else is dropped at poll
# time to keep the staged bundle lean and to enforce the consumer-not-producer scope.
_KEEP_TYPES = frozenset({
    "vulnerability", "attack-pattern",
    "intrusion-set", "campaign", "threat-actor", "malware", "tool",
    "relationship",
})


class TaxiiError(RuntimeError):
    """A TAXII fetch failed (network, HTTP, or a non-JSON/oversized response)."""


class TaxiiClient:
    """Minimal read-only TAXII 2.1 client. Auth is optional and read from the caller (the poll script
    reads it from the environment, never from argv): a bearer `token`, or `username`/`password` for
    HTTP Basic. `verify=False` disables TLS verification (discouraged; for a lab server with a self-
    signed cert only)."""

    def __init__(self, base_url: str, token: Optional[str] = None,
                 username: Optional[str] = None, password: Optional[str] = None,
                 timeout: float = 30.0, verify: bool = True):
        self.base_url = base_url.rstrip("/") + "/"
        self.timeout = timeout
        self._headers = {"Accept": _TAXII_MEDIA}
        if token:
            self._headers["Authorization"] = f"Bearer {token}"
        elif username is not None and password is not None:
            raw = f"{username}:{password}".encode("utf-8")
            self._headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        self._ssl_ctx = None
        if not verify:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._ssl_ctx = ctx

    def _get(self, url: str) -> tuple:
        """GET `url`, returning (parsed_json, response_headers). Raises TaxiiError on any failure.
        Only http/https URLs are allowed (an untrusted `next`/api-root value cannot redirect this to
        file:// or another scheme)."""
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise TaxiiError(f"refusing non-http(s) URL: {url!r}")
        req = urllib.request.Request(url, headers=self._headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl_ctx) as resp:
                raw = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    raise TaxiiError(f"response from {url} exceeds {_MAX_RESPONSE_BYTES} bytes")
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.URLError as e:
            raise TaxiiError(f"GET {url} failed: {e}") from e
        except OSError as e:
            raise TaxiiError(f"GET {url} failed: {e}") from e
        try:
            return json.loads(raw.decode("utf-8")), hdrs
        except (ValueError, UnicodeDecodeError) as e:
            raise TaxiiError(f"non-JSON response from {url}: {e}") from e

    def discover(self) -> dict:
        """GET the discovery endpoint (`<base>/taxii2/`) -> the server's discovery object (lists the
        available `api_roots` as absolute URLs)."""
        data, _ = self._get(urllib.parse.urljoin(self.base_url, "taxii2/"))
        return data if isinstance(data, dict) else {}

    def collections(self, api_root: str) -> list:
        """List the collections under an API root. `api_root` is an absolute URL from discover()."""
        url = api_root.rstrip("/") + "/collections/"
        data, _ = self._get(url)
        cols = data.get("collections") if isinstance(data, dict) else None
        return [c for c in (cols or []) if isinstance(c, dict)]

    def get_objects(self, api_root: str, collection_id: str, added_after: Optional[str] = None,
                    max_pages: int = _MAX_PAGES_DEFAULT) -> dict:
        """Fetch all STIX objects from one collection, following TAXII pagination (`more`/`next`).
        `added_after` requests only objects added after that timestamp (delta polling). Returns
        {"objects": [...], "added_after_next": <X-TAXII-Date-Added-Last or None>} -- the caller
        checkpoints `added_after_next` to make the next poll incremental."""
        base = api_root.rstrip("/") + f"/collections/{collection_id}/objects/"
        params: dict = {}
        if added_after:
            params["added_after"] = added_after
        objects: list = []
        last_added: Optional[str] = None
        pages = 0
        next_cursor: Optional[str] = None
        while pages < max_pages:
            q = dict(params)
            if next_cursor:
                q["next"] = next_cursor
            url = base + ("?" + urllib.parse.urlencode(q) if q else "")
            data, hdrs = self._get(url)
            if not isinstance(data, dict):
                break
            for o in (data.get("objects") or []):
                if isinstance(o, dict):
                    objects.append(o)
            last_added = hdrs.get("x-taxii-date-added-last") or last_added
            pages += 1
            if not data.get("more"):
                break
            next_cursor = data.get("next")
            if not next_cursor:
                break
        return {"objects": objects, "added_after_next": last_added}


def filter_objects(objects: list) -> list:
    """Keep only the STIX object types the offline consumer uses (see _KEEP_TYPES); drop the rest."""
    return [o for o in objects
            if isinstance(o, dict) and o.get("type") in _KEEP_TYPES]


def write_bundle(objects: list, path: Union[str, Path], merge: bool = True) -> int:
    """Write (or merge into) a STIX 2.1 bundle file at `path`; return the object count written. With
    merge=True (the default), existing objects in the file are kept and new ones deduped by `id`, so a
    delta poll appends rather than replaces -- the consumer's load_bundle reads the union. Scope filter
    is applied here too, so a caller cannot widen the staged bundle past the consumer's object set."""
    path = Path(path)
    by_id: dict = {}
    if merge and path.is_file():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
            for o in (existing.get("objects") or []):
                if isinstance(o, dict) and o.get("id"):
                    by_id[o["id"]] = o
        except (ValueError, OSError):
            by_id = {}   # a corrupt prior file is replaced, not fatal
    for o in filter_objects(objects):
        if o.get("id"):
            by_id[o["id"]] = o
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(by_id.values())}
    path.write_text(json.dumps(bundle, indent=1), encoding="utf-8")
    return len(bundle["objects"])


def load_checkpoint(path: Union[str, Path]) -> dict:
    """Read the per-collection `added_after` checkpoint state file (collection_id -> timestamp).
    Returns {} if absent or unreadable."""
    p = Path(path)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (ValueError, OSError):
        return {}


def save_checkpoint(path: Union[str, Path], state: dict) -> None:
    Path(path).write_text(json.dumps(state, indent=1), encoding="utf-8")
