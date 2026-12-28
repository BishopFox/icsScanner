"""Reads icsScanner's own check YAML files directly (not via icsScanner's CheckRegistry, which
this project deliberately does not depend on as a library — detection-gen is a standalone
consumer of icsScanner's check YAML as data, not a plugin loaded by icsScanner itself).

A CheckRecord's `detection_hints` field carries this project's own real input: `narrow`/`broad`
pattern lists, `transport`, `app_protocol`, `mitre_attack_id`. When a check has no
`detection_hints` at all (every check authored before 2026-08-21, or any future one where a
human simply didn't fill it in), `has_hints` is False and a code-inspection fallback
(not yet built) is the only other source of
truth. This loader does NOT invent hints when they're absent; it reports the absence honestly so
the generator can decide what to do (skip, warn, or fall back), rather than silently returning an
empty-but-present hints dict that would look identical to "no vulnerability class exists here."

CANDIDATES WITH HINTS, 2026-08-25: candidates (`kind: absent`) used to be excluded unconditionally
— the original reasoning was "there is no probe to detect for a stub with no implementation."
That reasoning doesn't hold for every candidate anymore: icsScanner's own "Scanner check vs.
standalone script" convention (`01-METHODOLOGY-AND-CHECKLISTS.md`) deliberately keeps some
fully-researched, wire-format-confirmed findings OUT of the active `checks/` registry (destructive-
uncertain, privileged-tier-unlocking, derived/computed, or still-undisclosed cases) — these are
real `kind: absent` candidates, but the underlying attack traffic is just as well-understood as
any active check's. A DETECTION for such a finding is safe to generate and ship even when the
ACTIVE probing tool is deliberately kept standalone or unbuilt — generating a Sigma/ESCU/Suricata
template never touches a live target, unlike running the check/script itself. So: a candidate is
now loaded for detection generation purposes if and only if it carries `detection_hints:` — a
candidate with no hints yet (the ordinary "still researching" case) is still excluded, since there
genuinely is nothing to generate from.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yaml

# detection_hints.status vocabulary. A check either produces a detection ("detected", the default
# when the key is absent) or carries an explicit reason why it produces none. The three non-default
# values each require a `reason` string; generate.py enforces that and treats them as "accounted for,
# zero output expected" so they don't trip the no-output CI gate.
STATUS_DETECTED = "detected"
STATUS_NOT_WIRE_DETECTABLE = "not_wire_detectable"   # e.g. encrypted SSH auth, blank/blank Telnet
STATUS_AWAITING_CAPTURE = "awaiting_capture"         # wire format not yet reverse-engineered
STATUS_INTENTIONALLY_OMITTED = "intentionally_omitted"  # signature would fire on routine traffic
VALID_STATUSES = frozenset({
    STATUS_DETECTED, STATUS_NOT_WIRE_DETECTABLE, STATUS_AWAITING_CAPTURE, STATUS_INTENTIONALLY_OMITTED,
})
# Statuses that legitimately produce zero rendered output (everything but the default).
NO_OUTPUT_STATUSES = VALID_STATUSES - {STATUS_DETECTED}

# Raw-string mirror of core.check.SHIPPABLE_DISCLOSURE_STATUSES (the authoritative set). detection-gen
# is standalone and imports nothing from the scanner's `core` — its own `core` package would shadow it
# anyway — so the copy lives here, letting the generator skip non-shippable checks and emit no detection
# rule for an embargoed finding by default. tests/smoke_test_disclosure_guard_sync.py holds it in step.
SHIPPABLE_DISCLOSURE = frozenset({"public", "disclosed-fixed"})

# detection_hints.<mode>.match — how to combine more than one pattern in a narrow/broad block.
#   "any" = alternatives (OR): one request carries ONE of them (e.g. several default credential
#           pairs, or two interchangeable identity queries).
#   "all" = co-occurrence (AND): one request/stream carries ALL of them (e.g. a login URL together
#           with its credential body, or a USER line followed by its PASS line).
# The two readings produce opposite rules — Sigma must OR vs AND its selections, and the Suricata/
# Zeek renderers must emit a single alternation vs several AND-ed clauses — and no default is right
# for every check, so generate.py REQUIRES an explicit value whenever a mode lists >1 pattern. A
# single-pattern mode ignores it. (Renderers fall back to "all" defensively if one slips through.)
MATCH_ANY = "any"
MATCH_ALL = "all"
VALID_MATCH = frozenset({MATCH_ANY, MATCH_ALL})


@dataclass
class CheckRecord:
    check_id: str
    protocol: str
    kind: Optional[str]
    destructive: bool
    confidence: str
    severity: Optional[str]
    cve_id: Optional[str]
    can_id: Optional[str]
    description: str
    fingerprint_precondition: Optional[dict]
    detection_hints: Optional[dict]
    source_path: Path
    disclosure_status: Optional[str] = None

    @property
    def has_hints(self) -> bool:
        return bool(self.detection_hints)

    @property
    def is_candidate(self) -> bool:
        return self.kind is None

    @property
    def detection_status(self) -> str:
        """The declared detection_hints.status, defaulting to 'detected' when absent."""
        if not self.detection_hints:
            return STATUS_DETECTED
        return self.detection_hints.get("status", STATUS_DETECTED)

    @property
    def detection_reason(self) -> Optional[str]:
        if not self.detection_hints:
            return None
        return self.detection_hints.get("reason")

    @property
    def is_shippable(self) -> bool:
        """True when this check's disclosure status permits public release. A check with no
        disclosure_status is treated as NOT shippable (fail-safe), matching export_public.py."""
        return self.disclosure_status in SHIPPABLE_DISCLOSURE


def load_check(path: Path) -> CheckRecord:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not data or "check_id" not in data:
        raise ValueError(f"{path}: not a valid icsScanner check file (missing check_id)")
    return CheckRecord(
        check_id=data["check_id"],
        protocol=data.get("protocol", "unknown"),
        kind=data.get("kind"),
        destructive=bool(data.get("destructive", False)),
        confidence=data.get("confidence", "low"),
        severity=data.get("severity"),
        cve_id=data.get("cve_id"),
        can_id=data.get("can_id"),
        description=data.get("description", ""),
        fingerprint_precondition=data.get("fingerprint_precondition"),
        detection_hints=data.get("detection_hints"),
        source_path=path,
        disclosure_status=data.get("disclosure_status"),
    )


def load_all_checks(checks_dir: Path, only_check_ids: Optional[list[str]] = None) -> list[CheckRecord]:
    """Loads every real check YAML under checks_dir, PLUS any candidate (kind: absent) that
    already carries detection_hints — see the module docstring's "CANDIDATES WITH HINTS" note.
    A candidate with no hints yet is still excluded; there's genuinely nothing to generate."""
    records = []
    for yaml_file in sorted(checks_dir.glob("**/*.yaml")):
        record = load_check(yaml_file)
        if record.is_candidate and not record.has_hints:
            continue
        if only_check_ids and record.check_id not in only_check_ids:
            continue
        records.append(record)
    return records
