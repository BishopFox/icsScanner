"""Offline STIX 2.1 bundle ingest — threat-intelligence CONSUMPTION, not production.

icsScanner correlates open, authoritative threat intel against its own inventory and findings; it
does not produce intelligence or attribution. This module reads a local STIX 2.1 bundle *file* (no
TAXII polling, no outbound network, so nothing about the inventory leaves the host) and builds a
CVE -> public-context map: the campaigns / threat actors / malware a bundle associates with a CVE,
the ATT&CK techniques linked to it, and any advisory references. `advisory_context(cve)` is then a
cheap lookup the reporter/enrich path uses to tag a finding whose CVE appears in the bundle.

The bundle path comes from the ICSSCANNER_STIX_BUNDLE environment variable, or an explicit
`load_bundle(path)`. With no bundle configured, `advisory_context()` returns None and the rest of
the tool is unaffected. Parsed with the stdlib json module only (no `stix2` dependency); the input
bundle is treated as untrusted data (parsed, never executed).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional, Union

# cve (upper) -> {"campaigns": [...], "actors": [...], "malware": [...],
#                 "techniques": [...], "advisories": [...]}
_CACHE: Optional[dict] = None
# ATT&CK technique id (upper, e.g. "T0855") -> {"actors": [...], "campaigns": [...], "malware": [...]}:
# who is KNOWN TO USE a technique. This powers the technique-level device join for findings that carry
# an ATT&CK-for-ICS technique id but no CVE the CVE map can key on. It is a CLASS-level signal ("this
# technique is used against this kind of device"), never attribution of a specific host to an actor;
# the reporter labels it as such. Built from the same bundle as _CACHE, from actor/campaign/malware
# --uses--> attack-pattern relationships (the ATT&CK STIX shape).
_TECH_CACHE: Optional[dict] = None
# ATT&CK technique id (upper) -> human-readable technique name, from the bundle's attack-pattern
# objects. Lets the SARIF taxonomy name each taxon instead of emitting a bare id.
_TECH_NAMES: Optional[dict] = None
_LOADED_FROM: Optional[str] = None

_SRC_KIND = {
    "campaign": "campaigns",
    "intrusion-set": "actors",
    "threat-actor": "actors",
    "malware": "malware",
    "tool": "malware",
}
_ATTACK_SOURCES = {"mitre-attack", "mitre-ics-attack", "mitre-attack-ics"}


def _add(lst: list, val) -> None:
    if val and val not in lst:
        lst.append(val)


def _cve_of(obj: dict) -> Optional[str]:
    """The CVE id a STIX object names, from external_references (source_name 'cve') or its name."""
    for ref in obj.get("external_references") or []:
        if str(ref.get("source_name", "")).lower() == "cve":
            cid = str(ref.get("external_id") or "").strip().upper()
            if cid.startswith("CVE-"):
                return cid
    name = str(obj.get("name", "")).strip().upper()
    return name if name.startswith("CVE-") else None


def _technique_of(obj: dict) -> Optional[str]:
    for ref in obj.get("external_references") or []:
        if str(ref.get("source_name", "")).lower() in _ATTACK_SOURCES:
            tid = str(ref.get("external_id") or "").strip()
            if tid:
                return tid
    return None


def _build(bundle: dict) -> dict:
    objects = [o for o in (bundle.get("objects") or []) if isinstance(o, dict)]
    by_id = {o["id"]: o for o in objects if o.get("id")}
    vuln_cve = {oid: _cve_of(o) for oid, o in by_id.items()
                if o.get("type") == "vulnerability" and _cve_of(o)}
    technique = {oid: _technique_of(o) for oid, o in by_id.items()
                 if o.get("type") == "attack-pattern" and _technique_of(o)}

    ctx: dict = {}

    def _slot(cve: str) -> dict:
        return ctx.setdefault(cve, {"campaigns": [], "actors": [], "malware": [],
                                    "techniques": [], "advisories": []})

    # A vulnerability object's own non-CVE references become advisory links.
    for oid, cve in vuln_cve.items():
        slot = _slot(cve)
        for ref in by_id[oid].get("external_references") or []:
            if str(ref.get("source_name", "")).lower() != "cve" and ref.get("url"):
                _add(slot["advisories"], ref["url"])

    # Relationships link actors/campaigns/malware/attack-patterns to a vulnerability (either direction).
    for o in objects:
        if o.get("type") != "relationship":
            continue
        src, tgt = by_id.get(o.get("source_ref")), o.get("target_ref")
        tgt_cve = vuln_cve.get(tgt)
        src_cve = vuln_cve.get(o.get("source_ref"))
        if tgt_cve and src:
            slot = _slot(tgt_cve)
            if src.get("type") == "attack-pattern":
                _add(slot["techniques"], technique.get(src.get("id")) or _technique_of(src))
            elif src.get("type") in _SRC_KIND and src.get("name"):
                _add(slot[_SRC_KIND[src["type"]]], src["name"])
        if src_cve and technique.get(tgt):
            _add(_slot(src_cve)["techniques"], technique[tgt])

    return {k: v for k, v in ctx.items() if any(v.values())}


def _build_techniques(bundle: dict) -> dict:
    """Build the ATT&CK technique -> {actors, campaigns, malware} map from the same bundle: who is
    known to use each technique. Reads actor/campaign/malware --uses--> attack-pattern relationships
    (handling either direction defensively), keyed by the attack-pattern's ATT&CK external id."""
    objects = [o for o in (bundle.get("objects") or []) if isinstance(o, dict)]
    by_id = {o["id"]: o for o in objects if o.get("id")}
    technique = {oid: _technique_of(o).upper() for oid, o in by_id.items()
                 if o.get("type") == "attack-pattern" and _technique_of(o)}

    tctx: dict = {}

    def _slot(tid: str) -> dict:
        return tctx.setdefault(tid, {"actors": [], "campaigns": [], "malware": []})

    for o in objects:
        if o.get("type") != "relationship":
            continue
        a_ref, b_ref = o.get("source_ref"), o.get("target_ref")
        for user_ref, ap_ref in ((a_ref, b_ref), (b_ref, a_ref)):
            tid = technique.get(ap_ref)
            user = by_id.get(user_ref)
            if tid and user and user.get("type") in _SRC_KIND and user.get("name"):
                _add(_slot(tid)[_SRC_KIND[user["type"]]], user["name"])

    return {k: v for k, v in tctx.items() if any(v.values())}


def _build_tech_names(bundle: dict) -> dict:
    """Map ATT&CK technique id (upper) -> technique name from the bundle's attack-pattern objects."""
    names: dict = {}
    for o in (bundle.get("objects") or []):
        if isinstance(o, dict) and o.get("type") == "attack-pattern":
            tid = _technique_of(o)
            if tid and o.get("name"):
                names[tid.upper()] = str(o["name"])
    return names


def load_bundle(path: Union[str, Path]) -> int:
    """Load a STIX 2.1 bundle file into the module caches (CVE map + technique map + technique names);
    return the number of CVEs with context. Raises on a missing or invalid file (callers wanting
    fail-soft should catch)."""
    global _CACHE, _TECH_CACHE, _TECH_NAMES, _LOADED_FROM
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        _CACHE = _build(data)
        _TECH_CACHE = _build_techniques(data)
        _TECH_NAMES = _build_tech_names(data)
    else:
        _CACHE, _TECH_CACHE, _TECH_NAMES = {}, {}, {}
    _LOADED_FROM = str(path)
    return len(_CACHE)


def _ensure_loaded() -> dict:
    global _CACHE, _TECH_CACHE, _TECH_NAMES
    if _CACHE is None:
        env = os.environ.get("ICSSCANNER_STIX_BUNDLE")
        if env and Path(env).is_file():
            try:
                load_bundle(env)
            except Exception:   # noqa: BLE001 - a bad bundle must not break scanning
                _CACHE, _TECH_CACHE, _TECH_NAMES = {}, {}, {}
        else:
            _CACHE, _TECH_CACHE, _TECH_NAMES = {}, {}, {}
    return _CACHE


def advisory_context(cve: Optional[str]) -> Optional[dict]:
    """Public context for a CVE from the loaded STIX bundle, or None when no bundle is configured or
    the CVE is absent. Returns only the non-empty of: campaigns, actors, malware, techniques,
    advisories."""
    if not cve:
        return None
    ctx = _ensure_loaded().get(str(cve).strip().upper())
    if not ctx:
        return None
    return {k: v for k, v in ctx.items() if v}


def technique_context(technique_id: Optional[str]) -> Optional[dict]:
    """Class-level context for an ATT&CK technique id from the loaded bundle: the actors / campaigns /
    malware KNOWN TO USE that technique. None when no bundle is configured or the technique is absent.
    This is a correlation signal about a technique, NOT evidence that a named actor targeted a specific
    host -- callers must present it as class-level, never as attribution."""
    if not technique_id:
        return None
    _ensure_loaded()  # populates both caches together
    ctx = (_TECH_CACHE or {}).get(str(technique_id).strip().upper())
    if not ctx:
        return None
    return {k: v for k, v in ctx.items() if v}


def technique_name(technique_id: Optional[str]) -> Optional[str]:
    """Human-readable name for an ATT&CK technique id from the loaded bundle, or None. Used to label
    SARIF taxonomy taxa; absent (None) when no bundle is loaded or the id is not in it."""
    if not technique_id:
        return None
    _ensure_loaded()
    return (_TECH_NAMES or {}).get(str(technique_id).strip().upper())


def reset() -> None:
    """Clear the module caches (used by tests and when reconfiguring the bundle path)."""
    global _CACHE, _TECH_CACHE, _TECH_NAMES, _LOADED_FROM
    _CACHE = None
    _TECH_CACHE = None
    _TECH_NAMES = None
    _LOADED_FROM = None
