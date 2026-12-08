#!/usr/bin/env python3
"""detection-gen — generates Sigma/Splunk ESCU/Suricata/Zeek detection templates from icsScanner's
own check YAML files. It renders every check that carries hand-authored `detection_hints:` metadata
(plus any candidate that carries hints — see core/check_loader.py). See README.md for
how each format is verified and for the project's scope/design decisions.

Disclosure: by default a check is rendered only when its `disclosure_status` is public or
disclosed-fixed, so detection rules are NOT generated for embargoed/undisclosed findings. Pass
--include-undisclosed to render the whole corpus locally (e.g. to detect your own pre-disclosure
findings in your own network). The public release pipeline (scripts/export_public.py) is the
authoritative disclosure filter; this skip keeps the generator's own output embargo-aware too.

Coverage: every real (non-candidate) check in the rendered set must either produce at least one
template or carry an explicit `detection_hints.status` (not_wire_detectable / awaiting_capture /
intentionally_omitted) with a reason. A real check that produces nothing and states no reason makes
the run exit non-zero — CI can then enforce "every check is either detected or has a stated reason."

Usage (run from detection-gen/, a subdirectory of the ics-scanner repo itself):
    python3 generate.py --checks-dir ../checks --out output/
    python3 generate.py --checks-dir ../checks --out output/ --include-undisclosed
    python3 generate.py --checks-dir ../checks --check-id telnet-sel-relay-access-level-1-default-password --out output/
"""

from __future__ import annotations

import argparse
from pathlib import Path

from core.check_loader import (
    NO_OUTPUT_STATUSES,
    STATUS_DETECTED,
    VALID_MATCH,
    VALID_STATUSES,
    load_all_checks,
)
from core.renderers import escu, sigma, suricata, zeek, zeek_policy, zeek_protocol, zeek_behavioral

_RENDERERS = {
    "sigma": (sigma, "yml"),
    "escu": (escu, "yml"),
    "suricata": (suricata, "rules"),
    "zeek": (zeek, "sig"),
    "zeek-policy": (zeek_policy, "zeek"),
    "zeek-protocol": (zeek_protocol, "zeek"),  # field-level protocol-analyzer-event policies
    "zeek-behavioral": (zeek_behavioral, "zeek"),  # connection-concurrency policy (pool exhaustion)
}


def generate_for_check(record, out_dir: Path, formats: list[str]) -> list[Path]:
    written = []
    for fmt in formats:
        module, ext = _RENDERERS[fmt]
        for mode in ("narrow", "broad", "behavioral"):
            content = module.render(record, mode)
            if content is None:
                continue
            fmt_dir = out_dir / fmt
            fmt_dir.mkdir(parents=True, exist_ok=True)
            # Some formats (ESCU) require the on-disk filename to be mechanically derived from
            # the content's own `name` field (contentctl's validate_file_name_matches_content_name()) —
            # a renderer exposing `output_filename()` opts into that instead of the default,
            # human-readable `{check_id}.{mode}.{ext}` scheme every other format uses.
            derive_name = getattr(module, "output_filename", None)
            derived = derive_name(record, mode) if derive_name else None
            out_path = fmt_dir / (derived if derived else f"{record.check_id}.{mode}.{ext}")
            out_path.write_text(content, encoding="utf-8")
            written.append(out_path)
    return written


def coverage_row(record, written) -> dict:
    """Per-check coverage fact: which formats produced a template (derived from each written file's
    parent dir), the declared detection status, and the reason when it produces nothing."""
    return {
        "check_id": record.check_id,
        "disclosure_status": record.disclosure_status,
        "is_candidate": record.is_candidate,
        "status": record.detection_status,
        "reason": record.detection_reason,
        "formats": sorted({p.parent.name for p in written}),
        "n_files": len(written),
    }


def status_errors(records) -> list[str]:
    """A declared non-default status must be from the known vocabulary and carry a reason."""
    errs = []
    for r in records:
        st = r.detection_status
        if st not in VALID_STATUSES:
            errs.append(f"{r.check_id}: unknown detection_hints.status {st!r} (choose from {sorted(VALID_STATUSES)})")
        elif st in NO_OUTPUT_STATUSES and not (r.detection_reason and str(r.detection_reason).strip()):
            errs.append(f"{r.check_id}: detection_hints.status {st!r} requires a non-empty reason")
    return errs


def combinator_errors(records) -> list[str]:
    """A narrow/broad block with >1 pattern must declare `match: any|all`. OR vs AND produce
    opposite rules across the three formats (Sigma `1 of` vs `all of`; Suricata/Zeek alternation vs
    AND-ed clauses) and no default is right for every check, so an undeclared multi-pattern block is
    a hard error rather than a silent guess. A single-pattern block needs none."""
    errs = []
    for r in records:
        if not r.has_hints:
            continue
        for mode in ("narrow", "broad"):
            blk = r.detection_hints.get(mode)
            if not isinstance(blk, dict):
                continue
            if len((blk.get("patterns") or [])) < 2:
                continue
            m = blk.get("match")
            if m is None:
                errs.append(f"{r.check_id} [{mode}]: {len(blk['patterns'])} patterns but no "
                            f"detection_hints.{mode}.match — set 'any' (alternatives) or 'all' (co-occurrence)")
            elif m not in VALID_MATCH:
                errs.append(f"{r.check_id} [{mode}]: detection_hints.{mode}.match {m!r} invalid "
                            f"(choose from {sorted(VALID_MATCH)})")
    return errs


def gate_failures(rows) -> list[str]:
    """Real (non-candidate) checks that produced no template and stated no reason — the gap the
    coverage feature exists to forbid. Candidates are advisory and never fail the run."""
    return [
        row["check_id"]
        for row in rows
        if not row["is_candidate"] and row["n_files"] == 0 and row["status"] == STATUS_DETECTED
    ]


DEFAULT_FORMATS = "sigma,escu,suricata,zeek,zeek-policy,zeek-protocol,zeek-behavioral"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--checks-dir", required=True, type=Path, help="Path to icsScanner's checks/ directory")
    parser.add_argument("--out", required=True, type=Path, help="Output directory for generated templates")
    parser.add_argument("--check-id", action="append", help="Generate for only this check_id (repeatable). Default: all checks with detection_hints.")
    parser.add_argument("--formats", default=DEFAULT_FORMATS, help=f"Comma-separated formats (default: {DEFAULT_FORMATS})")
    parser.add_argument("--include-undisclosed", action="store_true",
                        help="Also render checks whose disclosure_status is not public/disclosed-fixed. "
                             "Default: skip them so no detection rule is generated for an embargoed finding.")
    args = parser.parse_args()

    formats = [f.strip() for f in args.formats.split(",") if f.strip()]
    for f in formats:
        if f not in _RENDERERS:
            parser.error(f"unknown format {f!r} — choose from {list(_RENDERERS)}")

    records = load_all_checks(args.checks_dir, only_check_ids=args.check_id)

    # Disclosure filter: by default render only shippable (public / disclosed-fixed) checks, so no
    # detection rule is produced for an embargoed finding. --include-undisclosed restores the whole set.
    if args.include_undisclosed:
        kept, embargoed = records, []
    else:
        kept = [r for r in records if r.is_shippable]
        embargoed = [r for r in records if not r.is_shippable]

    hinted = [r for r in kept if r.has_hints]
    skipped = [r for r in kept if not r.has_hints]

    # Reject a malformed status (unknown value, or a non-default status with no reason) and any
    # multi-pattern block that doesn't declare its combinator, before writing anything — a typo'd
    # status would silently excuse a real coverage gap, and an undeclared combinator would silently
    # emit opposite rules across formats. The combinator is a static authoring rule, so it is checked
    # over the whole corpus (not just the disclosure-kept set), including --include-undisclosed checks.
    serrs = status_errors(kept)
    cerrs = combinator_errors(records)
    if serrs or cerrs:
        if serrs:
            print("detection_hints.status errors:")
            for e in serrs:
                print(f"  {e}")
        if cerrs:
            print("detection_hints.match errors:")
            for e in cerrs:
                print(f"  {e}")
        raise SystemExit(2)

    # Suricata SIDs are deduplicated across the WHOLE corpus (the bare hash can collide), so the map
    # is built from every check regardless of the disclosure filter or a --check-id subset —
    # otherwise a filtered or per-check regen could assign a SID a full run wouldn't.
    if "suricata" in formats:
        # `records` is already the whole corpus unless --check-id narrowed it; only then reload, so a
        # default run parses the checks dir once, not twice.
        corpus = records if not args.check_id else load_all_checks(args.checks_dir)
        full_hinted = [r for r in corpus if r.has_hints]
        suricata._SID_OVERRIDES = suricata.plan_sids(full_hinted)

    print(f"Loaded {len(records)} check(s) from {args.checks_dir}")
    if embargoed:
        print(f"  {len(embargoed)} skipped — disclosure_status not public/disclosed-fixed "
              f"(pass --include-undisclosed to render them)")
    print(f"  {len(hinted)} rendering, {len(skipped)} with no detection_hints")

    # Lint: report any detection_hints pattern the renderers will skip (trivially-generic in every
    # format, or stream-unsafe for zeek/suricata) so a low-quality pattern is visible, not silently
    # dropped. See core/pattern_quality.py (both gates added after real-traffic validation).
    from core.pattern_quality import pattern_quality_warnings
    lint = [w for r in hinted for w in pattern_quality_warnings(r)]
    if lint:
        print(f"\n  pattern-quality lint — {len(lint)} pattern(s) skipped:")
        for check_id, mode, reason, val in lint:
            print(f"    [{reason}] {check_id} ({mode}): {val!r}")

    rows = []
    total_written = 0
    for record in hinted:
        written = generate_for_check(record, args.out, formats)
        total_written += len(written)
        rows.append(coverage_row(record, written))
    # A real check with detection_hints absent still owes the gate an answer; carry it as a 0-file row.
    for record in skipped:
        rows.append(coverage_row(record, []))

    # Coverage table: the actionable rows are the ones that produced nothing. A detected check that
    # renders 0 files, or an undetectable one missing its reason, is a gap; a stated reason is not.
    zero = [r for r in rows if r["n_files"] == 0]
    detected = len(rows) - len(zero)
    explained = [r for r in zero if r["status"] in NO_OUTPUT_STATUSES]
    unexplained = [r for r in zero if r["status"] == STATUS_DETECTED]
    print(f"\ncoverage: {detected} check(s) produced templates; {len(explained)} explain zero output; "
          f"{len(unexplained)} produced nothing with no stated reason")
    if zero:
        print("  zero-output checks:")
        for r in sorted(zero, key=lambda x: (x["is_candidate"], x["check_id"])):
            kind = "candidate" if r["is_candidate"] else "check"
            reason = f" — {r['reason']}" if r["reason"] else ""
            print(f"    [{r['status']}] {kind} {r['check_id']}{reason}")

    print(f"\n{total_written} template file(s) written to {args.out}")

    failures = gate_failures(rows)
    if failures:
        print(f"\nCOVERAGE GATE FAILED: {len(failures)} real check(s) produce no detection and state no "
              f"reason. Fill detection_hints patterns, or set detection_hints.status with a reason:")
        for cid in sorted(failures):
            print(f"  {cid}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
