"""Builds the "out of scope for a network scanner" reference list straight from the check registry's
own candidate metadata — added 2026-12-13 (candidate-scope audit, lab-notes/candidate-scope-audit-2026-12-13.md).
These are candidate stubs for CVEs that can NEVER become an automated icsScanner check, for a reason
distinct from the two sibling dispositions: the vulnerable component is PC/engineering/design software
rather than a device service (`client-software`), or the attack vector is local/physical on the host
or device with no network-reachable path (`local-only`, CVSS AV:L/AV:P). Each such candidate carries a
structured `out_of_scope_reference: {category, reason}` block; this module collects them.

Same read-only, no-probing posture as core/not_automatable_list.py and core/credential_list.py: it only
reads already-loaded CheckMetadata, never opens a socket. It EXTRACTS rather than guesses — every field
is read verbatim from the candidate's own block (hand-curated, verified against the advisory during the
audit), not regex-parsed out of prose. Candidates without that block are simply not included.

Nothing here is disclosure: these are published CVEs, re-presented as structured data so a future
promotion/triage pass can see at a glance which stubs are parked by design, not "not built yet".
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

# human-readable labels for the out-of-scope categories (the `category` key in each block)
CATEGORY_LABELS: Dict[str, str] = {
    "client-software": "PC / engineering / design software (not a device service)",
    "local-only": "Local / physical attack vector (CVSS AV:L/AV:P, no network path)",
}


def _vendor_of(meta) -> str:
    fp = meta.fingerprint_precondition or {}
    v = fp.get("vendor")
    if v:
        return v
    cid = (meta.check_id or "").removeprefix("candidate-")
    return cid.split("-")[0].upper() if cid else "unknown"


def build_out_of_scope_entries(registry) -> List[Dict[str, Any]]:
    """Walk the registry's candidates, return one dict per candidate carrying an
    out_of_scope_reference block. Sorted by category label then vendor for stable, grouped output."""
    cands = registry.candidates() if callable(getattr(registry, "candidates", None)) else registry.candidates
    entries: List[Dict[str, Any]] = []
    for meta in cands:
        ref: Optional[dict] = getattr(meta, "out_of_scope_reference", None)
        if not ref:
            continue
        category = ref.get("category", "")
        entries.append({
            "check_id": meta.check_id,
            "vendor": _vendor_of(meta),
            "protocol": meta.protocol,
            "cve_id": meta.cve_id or "",
            "category": category,
            "category_label": CATEGORY_LABELS.get(category, category or "uncategorized"),
            "reason": ref.get("reason", ""),
            "description": meta.description or "",
            "disclosure_status": meta.disclosure_status,
            "references": meta.references or [],
        })
    entries.sort(key=lambda e: (e["category_label"], e["vendor"].lower(), e["check_id"]))
    return entries
