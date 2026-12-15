#!/usr/bin/env python3
"""coverage_matrix.py — generate COVERAGE.md, a plain, honest map of what icsScanner can see and
check, straight from the code (never hand-maintained): the active identity probes, the passive
parsers, and the vulnerability-check corpus. Read-only; the only thing it writes is the output doc.

Three independent tables, one per authoritative source, because the three use different granularity
(an active probe can be vendor-specific like `sixnet_bluetree`; a passive parser is keyed by the
port it reads; a check's `protocol` is the coarse service). Forcing them into one joined key would
invent coverage gaps that are really just naming differences, so they are kept separate.

The "tested" column means only that the probe/parser's parse logic is pinned by a unit test in
tests/ against a representative frame. It is NOT a claim that the probe was validated against a live
device or a real capture — that is a separate, stricter bar tracked on the roadmap (live-hardware
validation). Absence of a check mark means "no dedicated unit test found", not "broken".

Usage:  python3 scripts/coverage_matrix.py            # writes COVERAGE.md at the repo root
        python3 scripts/coverage_matrix.py --stdout   # print instead of writing
"""
from __future__ import annotations

import argparse
import glob
import inspect
import re
import sys
from collections import Counter
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from core import passive, fingerprint           # noqa: E402
from core.registry import CheckRegistry          # noqa: E402


def _default_port(fn):
    try:
        p = inspect.signature(fn).parameters.get("port")
        return p.default if p is not None else None
    except (TypeError, ValueError):
        return None


def _test_corpus() -> str:
    """Concatenated text of every tests/*.py — the evidence base for the 'tested' column."""
    out = []
    for f in sorted(glob.glob(str(REPO / "tests" / "*.py"))):
        try:
            out.append(Path(f).read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return "\n".join(out)


def _ck(b: bool) -> str:
    return "yes" if b else "—"


def _active_rows(tests: str):
    rows = []
    for key, fn in fingerprint.PROTOCOL_PROBES.items():
        name = key[:-9] if key.endswith("_identity") else key
        port = _default_port(fn)
        fname = getattr(fn, "__name__", "")
        tested = f"probe_{key}" in tests or (fname and fname in tests) or f'"{key}"' in tests or f"'{key}'" in tests
        rows.append((name, "—" if port is None else str(port), _ck(tested)))
    rows.sort(key=lambda r: r[0])
    return rows


_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def _delegated_names(fn, depth: int = 0, seen=None) -> set:
    """Validator/parser names a passive `_pa_` wrapper reaches, recursing one extra level through any
    `_pa_*` it delegates to (e.g. _pa_102 -> _pa_mms -> _mms_parse_identify), so the 'tested' credit
    can follow the real parse path, not just the wrapper's own name."""
    if seen is None:
        seen = set()
    names: set = set()
    try:
        src = inspect.getsource(fn)
    except (OSError, TypeError):
        return names
    for n in _CALL_RE.findall(src):
        names.add(n)
        if depth < 2 and n.startswith("_pa_") and n not in seen:
            seen.add(n)
            sub = getattr(passive, n, None)
            if sub is not None:
                names |= _delegated_names(sub, depth + 1, seen)
    return names


def _passive_tested(fn, tok: str, tests: str) -> bool:
    """A passive parser is 'tested' when a unit test pins its parse logic: directly (by the `_pa_`/
    `parse_` name), through the validator it delegates to (parse_*/*parse*/*_frame/_hello/_identify),
    or via the sibling active probe `probe_<tok>_identity` that shares that validator. The last two
    clauses stop the matrix from under-reporting parsers whose test drives them through the probe or an
    end-to-end capture rather than naming the `_pa_` wrapper."""
    if f"_pa_{tok}" in tests or f"parse_{tok}" in tests:
        return True
    if f"probe_{tok}_identity" in tests:
        return True
    for n in _delegated_names(fn):
        if (n.startswith("parse_") or "parse" in n or n.endswith("_frame")
                or n.endswith("_hello") or n.endswith("_identify")) and n in tests:
            return True
    return False


def _passive_rows(tests: str):
    agg = {}  # token -> {"udp": set(ports), "tcp": set(ports), "fn": wrapper}
    for l4, table in (("udp", passive._UDP_PORT_PARSERS), ("tcp", passive._TCP_PORT_PARSERS)):
        for port, fn in table.items():
            tok = fn.__name__
            tok = tok[4:] if tok.startswith("_pa_") else tok
            agg.setdefault(tok, {"udp": set(), "tcp": set(), "fn": fn})[l4].add(port)
    rows = []
    for tok in sorted(agg):
        u, t = agg[tok]["udp"], agg[tok]["tcp"]
        if u and t:
            l4 = "UDP+TCP"
        elif u:
            l4 = "UDP"
        else:
            l4 = "TCP"
        ports = ", ".join(str(p) for p in sorted(u | t))
        tested = _passive_tested(agg[tok]["fn"], tok, tests)
        rows.append((tok, l4, ports, _ck(tested)))
    return rows


def _l2_rows(tests: str):
    """L2 (Ethernet-frame-keyed) passive parsers. These dispatch by EtherType or destination MAC, not by
    an L4 port, so they are absent from the port-keyed table. The list mirrors dispatch()'s L2 branches;
    each entry references the real parser function + its EtherType/MAC constant, so a rename or removal in
    core/passive.py breaks this generator loudly instead of silently drifting."""
    P = passive

    def et(const: int, name: str) -> str:
        return f"0x{const:04X} ({name})"

    entries = [
        ("arp", et(P._ETH_P_ARP, "ARP"), P._parse_arp_frame),
        ("lldp", et(P._ETH_P_LLDP, "LLDP"), P.parse_lldp_frame),
        ("cdp", f"{P._CDP_MULTICAST} (CDP multicast)", P.parse_cdp_frame),
        ("profinet_dcp", et(P._ETH_P_PROFINET, "PROFINET-DCP"), P.parse_profinet_dcp_frame),
        ("iec61850_goose", et(P._ETH_P_GOOSE, "GOOSE"), P.parse_goose_frame),
        ("iec61850_sv", et(P._ETH_P_SV, "Sampled Values"), P.parse_sv_frame),
        ("ethercat", et(P._ETH_P_ETHERCAT, "EtherCAT"), P.parse_ethercat_frame),
        ("ruggedcom_rcdp", "802.3 length field (<0x0600)", P.parse_ruggedcom_rcdp_frame),
    ]
    rows = []
    for tok, keying, fn in entries:
        rows.append((tok, keying, _ck(fn.__name__ in tests)))
    rows.sort(key=lambda r: r[0])
    return rows


def _check_rows():
    reg = CheckRegistry(REPO / "checks").load()
    armed = list(reg.checks())
    cand = list(reg.candidates())
    protos = sorted({c.metadata.protocol for c in armed} | {c.protocol for c in cand})
    rows = []
    for p in protos:
        a = [c for c in armed if c.metadata.protocol == p]
        c_ = [c for c in cand if c.protocol == p]
        pub = sum(1 for c in a if c.metadata.disclosure_status.value == "public")
        fixed = sum(1 for c in a if c.metadata.disclosure_status.value == "disclosed-fixed")
        other = len(a) - pub - fixed
        cve = sum(1 for c in a if c.metadata.cve_id) + sum(1 for c in c_ if c.cve_id)
        rows.append((p, len(a), pub, fixed, other, len(c_), cve))
    rows.sort(key=lambda r: (-r[1], r[0]))
    return rows, len(armed), len(cand)


def build() -> str:
    tests = _test_corpus()
    active = _active_rows(tests)
    pas = _passive_rows(tests)
    l2 = _l2_rows(tests)
    checks, n_armed, n_cand = _check_rows()
    a_tested = sum(1 for r in active if r[2] == "yes")
    p_tested = sum(1 for r in pas if r[3] == "yes")
    l2_tested = sum(1 for r in l2 if r[2] == "yes")

    L = []
    L.append("# Detection coverage matrix")
    L.append("")
    L.append(f"_Generated from the code by `scripts/coverage_matrix.py` on {date.today()}. "
             "Re-run it after adding a probe, parser, or check — do not edit this file by hand._")
    L.append("")
    L.append("This is a plain map of what icsScanner can **identify** (active probes, passive "
             "parsers) and what it can **check** (the vulnerability-check corpus). The three tables "
             "are kept separate because they are keyed differently: an active probe may be "
             "vendor-specific, a passive parser is keyed by the port it reads, and a check's "
             "`protocol` is the coarse service. Reading a check mark across tables as a one-to-one "
             "mapping would be wrong.")
    L.append("")
    L.append("**What \"tested\" means:** the probe or parser's parse logic is pinned by a unit test "
             "in `tests/` against a representative frame. It is **not** a claim of validation against "
             "a live device or a real packet capture — that stricter bar is a separate roadmap item. "
             "A blank means no dedicated unit test was found, not that the code is broken.")
    L.append("")
    L.append(f"**Totals:** {len(active)} active identity probes ({a_tested} unit-tested), "
             f"{len(pas) + len(l2)} passive parsers ({p_tested + l2_tested} unit-tested — "
             f"{len(pas)} port-keyed, {len(l2)} L2 ethertype/MAC-keyed), "
             f"{n_armed} armed checks and {n_cand} candidate stubs across "
             f"{len(checks)} protocol groups.")
    L.append("")

    L.append("## Active identification probes")
    L.append("")
    L.append("Consent is not required to run an identity probe, but it does put one connection on "
             "the wire; passive mode below never does. Default port is the probe's own default — many "
             "accept an override.")
    L.append("")
    L.append("| Probe | Default port | Unit-tested |")
    L.append("|---|---|---|")
    for name, port, tested in active:
        L.append(f"| {name} | {port} | {tested} |")
    L.append("")

    L.append("## Passive identification parsers")
    L.append("")
    L.append("Used in zero-transmit mode (SPAN/TAP/pcap). These read traffic the device already "
             "sends; they put nothing on the wire.")
    L.append("")
    L.append("| Protocol | Layer 4 | Port(s) | Unit-tested |")
    L.append("|---|---|---|---|")
    for tok, l4, ports, tested in pas:
        L.append(f"| {tok} | {l4} | {ports} | {tested} |")
    L.append("")

    L.append("### Layer-2 passive parsers (ethertype / MAC-keyed)")
    L.append("")
    L.append("These recognize link-layer protocols that have no L4 port — they dispatch on the Ethernet "
             "frame's EtherType (or destination MAC), so they are keyed by the sending device's MAC, not "
             "an IP/port. Several (EtherCAT, PROFINET-DCP, GOOSE, Sampled Values) are fieldbus or "
             "substation protocols that are not IP-routable at all, so passive capture is the only way "
             "to see them.")
    L.append("")
    L.append("| Protocol | Keyed on | Unit-tested |")
    L.append("|---|---|---|")
    for tok, keying, tested in l2:
        L.append(f"| {tok} | {keying} | {tested} |")
    L.append("")

    L.append("## Vulnerability-check coverage by protocol")
    L.append("")
    L.append("Armed checks are shippable only when public or vendor-fixed (coordinated-disclosure "
             "rule). Candidate stubs are metadata for review and never run. Most checks are "
             "inventory-grade — see LIMITATIONS.md.")
    L.append("")
    L.append("| Protocol | Armed | public | fixed | other | Candidates | With CVE |")
    L.append("|---|---|---|---|---|---|---|")
    for p, a, pub, fixed, other, c_, cve in checks:
        L.append(f"| {p} | {a} | {pub} | {fixed} | {other} | {c_} | {cve} |")
    L.append("")
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate COVERAGE.md from the code.")
    ap.add_argument("--stdout", action="store_true", help="print instead of writing COVERAGE.md")
    args = ap.parse_args()
    doc = build()
    if args.stdout:
        sys.stdout.write(doc)
    else:
        (REPO / "COVERAGE.md").write_text(doc, encoding="utf-8")
        print(f"wrote {REPO / 'COVERAGE.md'} ({doc.count(chr(10))} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
