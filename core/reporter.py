"""Offline reporter: reads JSONL check-result output and renders text/HTML/CSV summaries.
Adapted from icsFuzzer's core/reporter.py (FuzzReporter). HTML and CSV report generation are
Milestone 5 work (00-PROJECT-CHARTER.md § Milestones), built 2026-08-16 alongside a diagnostic-
logging pass (core/logger.py:ScanLogger.log_event() — run_start/run_end/aliveness_failure/
credential_error sentinel records) so a report can show not just findings but what a run
actually covered and what went wrong, not just per-check outcomes.

Single aggregation implementation (build_summary()) backs the CLI text summary, the HTML/CSV
renderers, AND web/server.py's job-status JSON — previously web/server.py had its own parallel
in-memory aggregation that duplicated this logic; unified onto "read the JSONL after it's
written" since re-reading a few-hundred-KB log costs low-single-digit milliseconds next to the
scan itself, and every future field would otherwise need to be added twice.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# CVSS spec-version prefixes ("CVSS 3.1", "CVSS:3.1", "CVSS 4.0") must be stripped before
# searching for the actual score — see _severity_band()'s docstring for why this matters.
_CVSS_VERSION_RE = re.compile(r"CVSS:?\s*\d+\.\d+")
_NUMBER_RE = re.compile(r"\d+\.\d+")
_BAND_WORDS = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}


_LINK_RESOLVER = None


def _link_resolver():
    """Lazily-built, process-cached registry-backed link resolver (core/links.py)."""
    global _LINK_RESOLVER
    if _LINK_RESOLVER is None:
        from core.links import LinkResolver
        _LINK_RESOLVER = LinkResolver()
    return _LINK_RESOLVER


def _links_from_refs(references):
    """Fallback when a finding's check is no longer in the registry: build links from the log's own
    references (same trimming/filtering as the resolver)."""
    from core.links import build_links
    return build_links(references=references)


# ── OCSF 1.3.0 mapping helpers (core/reporter.py ScanReporter.to_ocsf). OCSF severity_id and
# confidence_id are closed integer enums; a value we don't recognize maps to 0 (Unknown), never
# guessed. "Unscored" findings (the majority here — default-cred checks with no CVE) map to
# severity_id 0, honestly saying "finding present, no severity score", not Informational.
_OCSF_SEVERITY_ID = {"critical": 5, "high": 4, "medium": 3, "low": 2}
_OCSF_CONFIDENCE_ID = {"high": 3, "medium": 2, "low": 1}
_CVSS_VER_RE = re.compile(r"CVSS:?\s*(\d+\.\d+)")
_CVSS_VEC_RE = re.compile(r"AV:[^\s)]+")


def _ocsf_iso_to_ms(ts: Optional[str]) -> Optional[int]:
    """ISO-8601 timestamp (as core/logger.py writes it) -> epoch milliseconds, OCSF's `time` unit."""
    if not ts:
        return None
    try:
        return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)
    except (ValueError, TypeError):
        return None


def _ocsf_cvss(raw: Optional[str], score: Optional[float]) -> list:
    """Build OCSF cvss objects from an EXISTING severity string — never invents a score (same rule as
    _severity_band). Returns [] unless a numeric base score was already parsed, so no score means no
    cvss object (the vulnerability's `severity` string still carries the raw value). version and
    vector_string are included only when literally present in the source text."""
    if score is None:
        return []
    obj = {"base_score": score}
    if raw:
        mv = _CVSS_VER_RE.search(raw)
        if mv:
            obj["version"] = mv.group(1)
        mvec = _CVSS_VEC_RE.search(raw)
        if mvec:
            obj["vector_string"] = mvec.group(0)
    return [obj]


def _ocsf_observable_type_id(target: str) -> int:
    """OCSF observable type_id: 2 = IP Address, 1 = Hostname."""
    try:
        ipaddress.ip_address(target)
        return 2
    except ValueError:
        return 1


# ── PDF support (core/reporter.py ScanReporter.to_pdf). The screen report is dark; print/PDF wants
# a light, paginated layout. This override block activates only under print media, so it changes the
# PDF without touching the on-screen HTML. Injected into _render_html(for_print=True).
_PRINT_STYLE = """<style>
  @page { size: A4; margin: 18mm 14mm 20mm; }
  @media print {
    :root {
      --bg: #ffffff; --panel: #ffffff; --border: #cccccc; --text: #111111;
      --muted: #555555; --accent: #0645ad; --danger: #b00020; --ok: #1a7f37;
    }
    body { max-width: none; padding: 0; }
    .panel { break-inside: avoid; border-radius: 0; }
    tr, svg, img { break-inside: avoid; }
    thead { display: table-header-group; }
    h1, h3 { break-after: avoid; }
    a { color: #0645ad; text-decoration: underline; }
    .kev-badge { color: #ffffff !important; background: #b00020 !important; }
    /* Keep every table inside the page box. Without a bounded layout the long unbreakable cells
       (ISO timestamps in the discovery inventory, NVD URLs in the References column) push the table
       wider than A4 and it runs off the page. table-layout: fixed bounds the column widths and
       overflow-wrap lets those tokens break so the content wraps instead of overflowing. */
    table { table-layout: fixed; width: 100%; font-size: 0.72rem; }
    th, td { overflow-wrap: anywhere; word-break: break-word; }
    code { overflow-wrap: anywhere; }
  }
</style>"""


def _html_to_pdf(html: str, out: Path) -> None:
    """Render a self-contained HTML string to PDF with whatever renderer is installed, so the
    scanner core carries no hard PDF dependency. Tries WeasyPrint (Python API), then a headless
    Chromium/Chrome, then wkhtmltopdf. Raises RuntimeError naming the options if none is found."""
    try:
        from weasyprint import HTML as _WeasyHTML   # noqa: PLC0415
    except Exception:   # noqa: BLE001 - ImportError, or OSError when its native libs are missing
        _WeasyHTML = None
    if _WeasyHTML is not None:
        _WeasyHTML(string=html).write_pdf(str(out))
        return

    import shutil
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "report.html"
        src.write_text(html, encoding="utf-8")
        for chrome in ("chromium", "chromium-browser", "google-chrome",
                       "google-chrome-stable", "chrome"):
            exe = shutil.which(chrome)
            if exe:
                subprocess.run(
                    [exe, "--headless", "--no-sandbox", "--disable-gpu",
                     "--no-pdf-header-footer", f"--print-to-pdf={out}", src.as_uri()],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return
        wk = shutil.which("wkhtmltopdf")
        if wk:
            subprocess.run([wk, "--enable-local-file-access", str(src), str(out)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
    raise RuntimeError(
        "no PDF renderer found -- install one of: WeasyPrint (pip install weasyprint), "
        "a Chromium/Chrome browser, or wkhtmltopdf")


# ── run-to-run diff ─────────────────────────────────────────────────────────
# What identifies an item across runs, and which fields count as a "change" when it persists.
_FINDING_TRACK = ("status", "confidence", "severity_band", "cve_id")
_DEVICE_TRACK = ("vendor", "model", "firmware", "matched_cves")


def _finding_key(f: dict) -> tuple:
    return (f.get("check_id") or "?", f.get("target") or "?")


def _finding_fields(f: dict) -> dict:
    return {k: f.get(k) for k in _FINDING_TRACK}


def _device_key(d: dict) -> str:
    return d.get("ip") or d.get("mac") or "?"


def _device_fields(d: dict) -> dict:
    extra = d.get("extra") or {}
    return {"vendor": d.get("vendor"), "model": extra.get("model"),
            "firmware": extra.get("firmware"),
            "matched_cves": sorted(extra.get("matched_cves") or [])}


def render_diff_text(diff: dict) -> str:
    """Render a run-to-run diff (from ScanReporter.diff_runs) as one readable text block."""
    c = diff["counts"]
    noun = "device" if diff["kind"] == "discovery" else "finding"
    out = [f"Run-to-run {diff['kind']} diff",
           f"  old: {diff['old_log']}  ({c['old_total']} {noun}(s))",
           f"  new: {diff['new_log']}  ({c['new_total']} {noun}(s))",
           f"  appeared {c['appeared']} | cleared {c['cleared']} | "
           f"changed {c['changed']} | unchanged {c['unchanged']}"]
    if diff["appeared"]:
        out.append("\nAppeared:")
        out += [f"  + {a['key']}" for a in diff["appeared"]]
    if diff["cleared"]:
        out.append("\nCleared:")
        out += [f"  - {a['key']}" for a in diff["cleared"]]
    if diff["changed"]:
        out.append("\nChanged:")
        for a in diff["changed"]:
            chs = ", ".join(f"{fld} {v['old']!r} -> {v['new']!r}" for fld, v in a["changes"].items())
            out.append(f"  ~ {a['key']}  ({chs})")
    return "\n".join(out)


class ScanReporter:
    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)

    def _latest_log(self) -> Optional[Path]:
        logs = sorted(self.output_dir.glob("icsscanner-*.jsonl"), reverse=True)
        return logs[0] if logs else None

    @staticmethod
    def _read_records(path: Path) -> list[dict]:
        records = []
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return records

    def diff_runs(self, old_log, new_log, *, discovery: bool = False) -> dict:
        """Classify each item in two saved runs as appeared / cleared / changed / unchanged.
        Findings are keyed by (check_id, target); discovery devices by IP, then MAC. A "changed"
        item is present in both runs with a differing tracked field (status / confidence / severity
        band / CVE for a finding; vendor / model / firmware / matched-CVE set for a device). Raises
        ValueError if either log has no records of the requested kind."""
        old_log, new_log = Path(old_log), Path(new_log)
        if discovery:
            old_s = self.build_discovery_summary(old_log)
            new_s = self.build_discovery_summary(new_log)
            if old_s is None or new_s is None:
                raise ValueError("one or both logs have no discovery records")
            old_items = {_device_key(d): d for d in old_s["devices"]}
            new_items = {_device_key(d): d for d in new_s["devices"]}
            track, fields = _DEVICE_TRACK, _device_fields

            def label(k, _it):
                return k
        else:
            old_s = self.build_summary(old_log)
            new_s = self.build_summary(new_log)
            if old_s is None or new_s is None:
                raise ValueError("one or both logs have no check findings")
            old_items = {_finding_key(f): f for f in old_s["findings"]}
            new_items = {_finding_key(f): f for f in new_s["findings"]}
            track, fields = _FINDING_TRACK, _finding_fields

            def label(k, _it):
                return f"{k[0]} on {k[1]}"

        ok, nk = set(old_items), set(new_items)
        appeared = [{"key": label(k, new_items[k]), "item": new_items[k]}
                    for k in sorted(nk - ok, key=str)]
        cleared = [{"key": label(k, old_items[k]), "item": old_items[k]}
                   for k in sorted(ok - nk, key=str)]
        changed, unchanged = [], 0
        for k in sorted(ok & nk, key=str):
            of, nf = fields(old_items[k]), fields(new_items[k])
            d = {fld: {"old": of.get(fld), "new": nf.get(fld)}
                 for fld in track if of.get(fld) != nf.get(fld)}
            if d:
                changed.append({"key": label(k, new_items[k]), "changes": d, "item": new_items[k]})
            else:
                unchanged += 1
        return {
            "kind": "discovery" if discovery else "findings",
            "old_log": str(old_log), "new_log": str(new_log),
            "appeared": appeared, "cleared": cleared, "changed": changed,
            "counts": {"appeared": len(appeared), "cleared": len(cleared),
                       "changed": len(changed), "unchanged": unchanged,
                       "old_total": len(old_items), "new_total": len(new_items)},
        }

    @staticmethod
    def _severity_band(raw: Optional[str]) -> tuple[str, Optional[float]]:
        """Buckets an EXISTING severity value into the public CVSS score->band table — never
        invents a score (02-DISCLOSURE-PLAYBOOK.md: "CVSS — copied, not re-derived"). `severity`
        is free text in this project (only 15/98 real checks set it at all, in wildly
        inconsistent formats: bare words like "critical", "10.0 CRITICAL (score only...)", full
        CVSS vector strings, or hedged placeholders like "score not confirmed..."), so this is
        deliberately conservative:

        1. A bare band word ("critical"/"high"/"medium"/"low") matches directly.
        2. Strip any CVSS SPEC-VERSION prefix ("CVSS 3.1", "CVSS:3.1") before searching for a
           score. Without this, a naive first-number search grabs the version number instead of
           the score on most real vector-string-shaped severity values in this checkout (e.g.
           "CVSS:3.1/AV:N/.../A:H (7.5 HIGH...)" would match "3.1", not "7.5") — a real
           correctness bug, not cosmetic, since it silently misclassifies High/Critical findings
           as Low (3.1 falls in the 0.1-3.9 band).
        3. No confident number found (e.g. "score not confirmed in this pass...") -> "Unscored",
           never guessed, never dropped. Given most checks here are default-creds findings with
           no CVE at all, "Unscored" is legitimately the majority bucket — accurate, not a bug.

        Known, documented limitation: one check embeds two scores from two different CVSS
        versions (e.g. "CVSS 3.1: 8.6 / CVSS 4.0: 9.3") — this picks the first-listed one
        deterministically. The raw string is always shown in full in the report regardless of
        which one drives the rollup bucket, so nothing is hidden, just bucketed by one of the two.

        Near-miss caught 2026-08-16 via a live JVN/MyJVN fixture (core/jvn_feed.py): JVN's raw
        API returns whole-number CVSS scores like `score="7"` with no decimal point, which this
        regex doesn't match — first "fix" attempted was loosening `_NUMBER_RE` to accept bare
        integers too, which immediately regressed: hedged placeholder text containing incidental
        integers (e.g. "...see CISA ICSA-17-024-01") started false-matching "17" as a score.
        Reverted. Fixed at the actual source instead — core/jvn_feed.py normalizes every score to
        always carry a decimal (`7` -> `7.0`) before building the severity string, matching the
        format every hand-written check in this checkout already uses — not touched here.

        Same issue recurred 2026-08-16 with a THIRD source, CISA's CSAF feed (core/csaf_feed.py)
        — its baseScore field is sometimes a bare JSON integer too (confirmed: CVE-2024-51545's
        baseScore is the int `10`, not `10.0`). Same fix, same place: normalized at the source in
        csaf_feed.py:_format_severity(), not here — two independent external sources hitting the
        identical gap is a good sign this regex-tightening-here approach really was the wrong
        fix, and normalize-at-the-source really is the right general pattern for this class of
        issue.
        """
        if not raw:
            return "Unscored", None
        stripped = raw.strip().lower()
        if stripped in _BAND_WORDS:
            return _BAND_WORDS[stripped], None
        remainder = _CVSS_VERSION_RE.sub("", raw)
        m = _NUMBER_RE.search(remainder)
        if m:
            score = float(m.group())
            if score >= 9.0:
                return "Critical", score
            if score >= 7.0:
                return "High", score
            if score >= 4.0:
                return "Medium", score
            if score >= 0.1:
                return "Low", score
        return "Unscored", None

    def build_summary(self, log_path: Optional[Path] = None) -> Optional[dict]:
        """Single aggregation implementation — summarize(), to_html(), to_csv(), and
        web/server.py's job.summary all call this. Returns None if no log file / no check
        records exist (callers decide how to surface that — a print for summarize(), a
        ValueError for the file-writing renderers)."""
        path = log_path or self._latest_log()
        if not path or not path.exists():
            return None

        records = self._read_records(path)
        check_records = [r for r in records if r.get("check_id") and not r.get("type")]
        if not check_records:
            return None
        run_events = [r for r in records if r.get("type")]

        confirmed = [r for r in check_records if r.get("status") == "confirmed"]
        fp_only = [r for r in check_records if r.get("status") == "likely-affected-fingerprint-only"]
        errors = [r for r in check_records if r.get("status") == "error"]

        by_protocol: dict[str, int] = defaultdict(int)
        by_confidence: dict[str, int] = defaultdict(int)
        by_severity: dict[str, int] = defaultdict(int)

        for r in check_records:
            by_protocol[r.get("protocol", "unknown")] += 1
            if r.get("status") == "confirmed":
                by_confidence[r.get("confidence", "unknown")] += 1
                band, _ = self._severity_band(r.get("severity"))
                by_severity[band] += 1

        # confirmed + fingerprint-only — not-applicable/clean-error stay as rollup counts only,
        # matching what the CLI/web summary have always shown; itemizing all ~98 not-applicable
        # rows per target would be noise, not signal.
        from core.exploit_intel import enrich as _exploit_enrich
        findings = []
        for r in confirmed + fp_only:
            band, score = self._severity_band(r.get("severity"))
            # Resolve the ATT&CK-for-ICS technique id first so enrich() can attach class-level
            # technique context (who is known to use it) alongside the CVE-level threat intel.
            mitre_id = (_link_resolver().technique_for(r.get("check_id")) or r.get("mitre_attack_id"))
            intel = _exploit_enrich(r.get("cve_id"), band,
                                    status=r.get("status"), confidence=r.get("confidence"),
                                    technique=mitre_id)
            findings.append({
                "kev": intel["kev"],
                "kev_ransomware": intel["kev_ransomware"],
                "epss": intel["epss"],
                "epss_pct": intel["epss_pct"],
                "priority_label": intel["priority_label"],
                "_priority_key": intel["priority_key"],
                "exposure": intel["exposure"],
                # ATT&CK-for-ICS technique id (detection_hints.mitre_attack_id), resolved from the
                # registry by check_id; falls back to the log record if a check left the registry.
                "mitre_attack_id": mitre_id,
                # Public threat-intel context from an offline STIX bundle (None unless one is
                # configured); the compact tag is already folded into priority_label.
                "threat_intel": intel.get("threat_intel"),
                # Class-level technique context (who is known to use this technique) -- a correlation
                # signal, NOT attribution of this host to an actor; rendered with that caveat.
                "technique_intel": intel.get("technique_intel"),
                "check_id": r.get("check_id"),
                "target": r.get("target"),
                "protocol": r.get("protocol"),
                "status": r.get("status"),
                "confidence": r.get("confidence"),
                "cve_id": r.get("cve_id"),
                "can_id": r.get("can_id"),
                "severity_raw": r.get("severity"),
                "severity_band": band,
                "severity_score": score,
                "references": r.get("references") or [],
                # Report links: advisory_url + http(s) references + structured links (the NVD link
                # from cve_id is rendered separately in the CVE column). Resolved from the check's
                # metadata; see core/links.py. Falls back to the log's own references if a check is
                # no longer in the registry.
                "links": (_link_resolver().for_finding(r.get("check_id"), cve_id=None)
                          or _links_from_refs(r.get("references"))),
                "destructive": bool(r.get("destructive")),
                "description": r.get("description"),
                "duration_ms": r.get("duration_ms"),
                "evidence_hex": r.get("evidence_hex"),
                # ISO-8601 detection time from the log record, carried through for the OCSF `time`
                # field (to_ocsf). None-safe: to_ocsf falls back to the run time then to now.
                "timestamp": r.get("timestamp"),
            })

        # Rank by real-world exploitability: confirmed over fingerprint-only, then KEV/EPSS priority,
        # then CVSS score — so known-exploited CVEs surface first (see core/exploit_intel.py).
        findings.sort(key=lambda f: (f["status"] == "confirmed", f.get("_priority_key", 0),
                                     f.get("severity_score") or 0), reverse=True)

        return {
            "log_path": path,
            "total": len(check_records),
            "confirmed": len(confirmed),
            "fingerprint_only": len(fp_only),
            "errors": len(errors),
            "by_protocol": dict(sorted(by_protocol.items())),
            "by_confidence": dict(sorted(by_confidence.items(), key=lambda kv: -kv[1])),
            "by_severity": dict(sorted(by_severity.items(), key=lambda kv: -kv[1])),
            "findings": findings,
            "device_intel": self._device_intel_rollup(findings),
            "run_events": run_events,
        }

    @staticmethod
    def _device_intel_rollup(findings: list) -> list:
        """Group the per-finding threat-intel context by target device, so a report can highlight which
        discovered hosts carry threat intel. Two signal classes per device, kept distinct: CVE-level
        (actors/campaigns/malware a bundle ties to a CVE the device has) and technique-level ('ttp_*':
        who is known to use an ATT&CK-for-ICS technique the device's findings map to -- a class signal,
        NOT attribution). Only devices with at least one intel signal are returned (devices whose CVEs
        have no bundle context stay in the findings table, not here). Empty when no STIX bundle is loaded."""
        def _push(lst: list, val) -> None:
            if val and val not in lst:
                lst.append(val)

        by_dev: dict = {}
        for f in findings:
            tgt = f.get("target")
            if not tgt:
                continue
            ti = f.get("threat_intel") or {}
            tech = f.get("technique_intel") or {}
            if not (ti or tech):
                continue
            d = by_dev.setdefault(tgt, {
                "target": tgt, "cves": [], "kev": False, "max_epss": None, "techniques": [],
                "actors": [], "campaigns": [], "malware": [],
                "ttp_actors": [], "ttp_campaigns": [], "ttp_malware": [],
            })
            if f.get("cve_id"):
                _push(d["cves"], f["cve_id"])
            if f.get("kev"):
                d["kev"] = True
            if f.get("epss") is not None:
                d["max_epss"] = f["epss"] if d["max_epss"] is None else max(d["max_epss"], f["epss"])
            if f.get("mitre_attack_id"):
                _push(d["techniques"], f["mitre_attack_id"])
            for key in ("actors", "campaigns", "malware"):
                for v in (ti.get(key) or []):
                    _push(d[key], v)
                for v in (tech.get(key) or []):
                    _push(d["ttp_" + key], v)

        out = [d for d in by_dev.values()
               if d["actors"] or d["campaigns"] or d["malware"]
               or d["ttp_actors"] or d["ttp_campaigns"] or d["ttp_malware"]]
        out.sort(key=lambda d: (d["kev"], d["max_epss"] or 0.0, len(d["cves"])), reverse=True)
        return out

    def summarize(self, log_path: Optional[Path] = None) -> None:
        summary = self.build_summary(log_path)
        if summary is None:
            path = log_path or self._latest_log()
            if not path or not path.exists():
                print("[report] No log file found.")
            else:
                print("[report] No check records found in log.")
            return

        confirmed_findings = [f for f in summary["findings"] if f["status"] == "confirmed"]

        print("\n" + "=" * 60)
        print(" icsScanner — Scan Report")
        print("=" * 60)
        print(f"  Log file:              {summary['log_path'].name}")
        print(f"  Total checks run:      {summary['total']}")
        print(f"  Confirmed:             {summary['confirmed']}")
        print(f"  Fingerprint-only:      {summary['fingerprint_only']}  (destructive, not actively probed)")
        print(f"  Errors:                {summary['errors']}")

        if summary["by_protocol"]:
            print("\n  By Protocol:")
            for proto, count in summary["by_protocol"].items():
                print(f"    {proto:<14} {count}")

        if confirmed_findings:
            print("\n  Confirmed findings (triage):")
            print(
                f"  {'Check ID':<28} {'CVE/CAN':<24} {'Confidence':<10} "
                f"{'Protocol':<10} {'ATT&CK':<8} Description"
            )
            print("  " + "-" * 108)
            for f in confirmed_findings:
                cve = f["cve_id"] or f["can_id"] or "n/a"
                print(
                    f"  {f['check_id']:<28} {cve:<24} {f['confidence'] or '?':<10} "
                    f"{f['protocol'] or '?':<10} {(f.get('mitre_attack_id') or '-'):<8} "
                    f"{(f['description'] or '?')[:42]}"
                )

        if summary["by_confidence"]:
            print("\n  Confirmed-finding Confidence Breakdown:")
            for level, count in summary["by_confidence"].items():
                print(f"    {level:<10} {count}")

        device_intel = summary.get("device_intel") or []
        if device_intel:
            print("\n  Threat intel by device (offline STIX bundle):")
            for d in device_intel:
                flags = []
                if d["kev"]:
                    flags.append("KEV")
                if d["max_epss"] is not None:
                    flags.append(f"EPSS {d['max_epss']:.0%}")
                head = f"    {d['target']}"
                if flags:
                    head += f"  [{', '.join(flags)}]"
                if d["cves"]:
                    head += f"  {len(d['cves'])} CVE(s)"
                print(head)
                cve_lvl = (d["actors"] or []) + (d["campaigns"] or []) + (d["malware"] or [])
                if cve_lvl:
                    print(f"      CVE-linked: {', '.join(cve_lvl)}")
                ttp_lvl = (d["ttp_actors"] or []) + (d["ttp_campaigns"] or []) + (d["ttp_malware"] or [])
                if ttp_lvl:
                    print(f"      Technique-level (class signal, not attribution): {', '.join(ttp_lvl)}")

        print("=" * 60 + "\n")

    def to_html(
        self,
        log_path: Optional[Path] = None,
        output_path: Optional[Path] = None,
        include_evidence: bool = False,
    ) -> Path:
        """Self-contained HTML (inline <style>, no CDN) — dark-theme tokens/status classes
        match web/page.py for visual consistency with the web UI. Raises ValueError if no
        log/records found (a file-writing method can't silently no-op the way summarize()'s
        print can)."""
        summary = self.build_summary(log_path)
        if summary is None:
            raise ValueError(f"no check records found for {log_path or self._latest_log()}")

        path = summary["log_path"]
        out = output_path or path.with_suffix(".html")
        html = _render_html(summary, include_evidence=include_evidence)
        out.write_text(html, encoding="utf-8")
        return out

    def to_csv(
        self,
        log_path: Optional[Path] = None,
        output_path: Optional[Path] = None,
        include_evidence: bool = False,
    ) -> Path:
        """One row per finding (confirmed + fingerprint-only, same set to_html uses) — no
        rollup/summary block mixed in, CSV stays one-shape-per-row for spreadsheet tools.
        `references` semicolon-joined (a CSV cell can't hold a list). Raises ValueError if no
        log/records found."""
        summary = self.build_summary(log_path)
        if summary is None:
            raise ValueError(f"no check records found for {log_path or self._latest_log()}")

        path = summary["log_path"]
        out = output_path or path.with_suffix(".csv")

        fields = [
            "check_id", "target", "protocol", "status", "confidence",
            "cve_id", "nvd_url", "kev", "kev_ransomware", "epss", "priority_label",
            "mitre_attack_id", "can_id", "severity_raw", "severity_band",
            # Threat-intel context from an offline STIX bundle (empty without one). ti_* are CVE-linked;
            # ttp_users is class-level (who is known to use the finding's ATT&CK technique), NOT host
            # attribution -- see the column's provenance in to_sarif/the HTML device rollup.
            "ti_actors", "ti_malware", "ttp_users",
            "references", "links", "destructive", "description", "duration_ms",
        ]
        if include_evidence:
            fields.append("evidence_hex")

        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for finding in summary["findings"]:
                row = dict(finding)
                row["references"] = "; ".join(row.get("references") or [])
                # nvd_url from cve_id + the resolved advisory/reference/custom links, for SIEM ingestion.
                row["nvd_url"] = (f"https://nvd.nist.gov/vuln/detail/{finding['cve_id']}"
                                  if finding.get("cve_id") else "")
                row["links"] = "; ".join(l["url"] for l in finding.get("links", []))
                ti = finding.get("threat_intel") or {}
                tech = finding.get("technique_intel") or {}
                row["ti_actors"] = "; ".join(ti.get("actors") or [])
                row["ti_malware"] = "; ".join(ti.get("malware") or [])
                row["ttp_users"] = "; ".join((tech.get("actors") or [])
                                             + (tech.get("campaigns") or [])
                                             + (tech.get("malware") or []))
                if not include_evidence:
                    row.pop("evidence_hex", None)
                writer.writerow(row)

        return out

    def to_sarif(
        self,
        log_path: Optional[Path] = None,
        output_path: Optional[Path] = None,
        include_evidence: bool = False,
    ) -> Path:
        """SARIF 2.1.0 (OASIS) export for SIEM / code-scanning ingestion. One SARIF `result` per
        finding (confirmed + fingerprint-only, the same set to_html/to_csv use), one `rule` per
        distinct check_id. A network finding has no source-file location, so each result's location
        is a logicalLocation naming the target host; the CVE / KEV / EPSS / exposure / ATT&CK context
        rides in the result and rule property bags. Raises ValueError if no log/records found."""
        summary = self.build_summary(log_path)
        if summary is None:
            raise ValueError(f"no check records found for {log_path or self._latest_log()}")

        try:
            from icsscanner import VERSION as _ver
        except Exception:   # noqa: BLE001 - version is cosmetic metadata, never block the export
            _ver = "0"

        path = summary["log_path"]
        out = output_path or path.with_suffix(".sarif")

        # SARIF result level from the CVSS band; status/confidence ride in properties, not the level.
        _level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}

        # SARIF taxonomy: MITRE ATT&CK for ICS. A technique id is a classification, so it is expressed
        # the SARIF-native way -- a `taxonomies` toolComponent of taxa, with each rule linked to its
        # taxon via a `relationships` entry -- in addition to the `attack/<id>` tag that tag-reading
        # consumers (e.g. code scanning) use. STIX threat-intel (actors/campaigns/malware) is NOT a
        # taxonomy and stays in the result property bag. Technique names come from the loaded ATT&CK
        # bundle when present (core/stix_feed.technique_name); the taxonomy lists only the techniques
        # findings actually reference, so isComprehensive is false.
        from core import stix_feed as _stix
        _ATTACK_ICS_GUID = "f8e7d6c5-b4a3-4210-9f8e-7d6c5b4a3210"  # stable component guid for cross-refs
        tech_ids: list[str] = []
        for f in summary["findings"]:
            tid = f.get("mitre_attack_id")
            if tid and tid not in tech_ids:
                tech_ids.append(tid)
        taxa: list[dict] = []
        taxon_index: dict[str, int] = {}
        for tid in tech_ids:
            taxon_index[tid] = len(taxa)
            base, _, sub = str(tid).partition(".")
            help_uri = f"https://attack.mitre.org/techniques/{base}/" + (f"{sub}/" if sub else "")
            taxon = {"id": tid, "helpUri": help_uri}
            name = _stix.technique_name(tid)
            if name:
                taxon["name"] = name
            taxa.append(taxon)

        rules: list[dict] = []
        rule_index: dict[str, int] = {}
        results: list[dict] = []
        for f in summary["findings"]:
            cid = f.get("check_id") or "unknown"
            if cid not in rule_index:
                rule_index[cid] = len(rules)
                rule = {
                    "id": cid,
                    "name": cid,
                    "shortDescription": {"text": (f.get("description") or cid)[:120]},
                    "properties": {"tags": ["ics", "ot"]},
                }
                help_uri = (next((l["url"] for l in (f.get("links") or []) if l.get("url")), None)
                            or (f"https://nvd.nist.gov/vuln/detail/{f['cve_id']}"
                                if f.get("cve_id") else None))
                if help_uri:
                    rule["helpUri"] = help_uri
                if f.get("mitre_attack_id"):
                    rule["properties"]["tags"].append(f"attack/{str(f['mitre_attack_id']).lower()}")
                    rule["properties"]["mitre_attack_id"] = f["mitre_attack_id"]
                    ti = taxon_index.get(f["mitre_attack_id"])
                    if ti is not None:
                        # kind "relevant": the rule detects activity relevant to the technique -- an
                        # honest link, not a claim the rule is equal to or a superset of the technique.
                        rule["relationships"] = [{
                            "target": {
                                "id": f["mitre_attack_id"], "index": ti,
                                "toolComponent": {"name": "MITRE ATT&CK for ICS",
                                                  "guid": _ATTACK_ICS_GUID, "index": 0},
                            },
                            "kinds": ["relevant"],
                        }]
                rules.append(rule)

            props = {
                "status": f.get("status"), "confidence": f.get("confidence"),
                "protocol": f.get("protocol"), "cve_id": f.get("cve_id"),
                "kev": f.get("kev"), "epss": f.get("epss"),
                "priority_label": f.get("priority_label"), "exposure": f.get("exposure"),
                "mitre_attack_id": f.get("mitre_attack_id"),
                "severity_band": f.get("severity_band"), "severity_score": f.get("severity_score"),
            }
            if f.get("threat_intel"):
                props["threat_intel"] = f["threat_intel"]
            if f.get("technique_intel"):
                # Class-level ATT&CK-technique context. The `basis` key is carried into the machine
                # output so a SARIF consumer cannot mistake it for attribution of this host to an actor.
                props["technique_intel"] = {
                    "basis": "class-level: technique used against this class of device, not host attribution",
                    **f["technique_intel"],
                }
            if include_evidence and f.get("evidence_hex"):
                props["evidence_hex"] = f["evidence_hex"]
            props = {k: v for k, v in props.items() if v is not None}

            result = {
                "ruleId": cid, "ruleIndex": rule_index[cid],
                "level": _level.get((f.get("severity_band") or "").lower(), "note"),
                "message": {"text": f.get("description") or cid},
                "properties": props,
            }
            if f.get("target"):
                result["locations"] = [{
                    "logicalLocations": [{"fullyQualifiedName": f["target"], "kind": "resource"}],
                }]
            results.append(result)

        run = {
            "tool": {"driver": {
                "name": "icsScanner",
                "informationUri": "https://github.com/BishopFox/icsscanner",
                "version": _ver,
                "rules": rules,
            }},
            "results": results,
        }
        if taxa:
            run["taxonomies"] = [{
                "name": "MITRE ATT&CK for ICS",
                "guid": _ATTACK_ICS_GUID,
                "organization": "MITRE",
                "informationUri": "https://attack.mitre.org/matrices/ics/",
                "shortDescription": {"text": "MITRE ATT&CK for Industrial Control Systems technique taxonomy."},
                "isComprehensive": False,   # only techniques referenced by findings are listed
                "taxa": taxa,
            }]
        doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [run],
        }
        out.write_text(json.dumps(doc, indent=2, default=str) + "\n", encoding="utf-8")
        return out

    def to_ocsf(
        self,
        log_path: Optional[Path] = None,
        output_path: Optional[Path] = None,
        include_evidence: bool = False,
    ) -> Path:
        """OCSF 1.3.0 Findings export for SIEM / security-data-lake ingestion (AWS Security Lake,
        Splunk, etc.). Output is a JSON array of OCSF event objects — the format Security Lake and
        Hub consume — one per finding (confirmed + fingerprint-only, the same set to_sarif/to_csv
        use). Raises ValueError if no log/records found.

        Class choice per finding (deliberate, not a shortcut): OCSF Vulnerability Finding (2002)
        requires at_least_one(cve, cwe) in each `vulnerabilities` entry. A CVE-bearing finding maps
        to 2002 with that CVE; the many default-credential / config findings here carry no CVE and
        no structured CWE, so forcing them into 2002 would be invalid — they map to Detection
        Finding (2004) instead, carried in finding_info + message. Both classes share the common
        `finding` base built below.

        Profiles: this export does NOT declare the cloud/osint/host OCSF profiles, so the profile-
        gated `cloud` and `osint` attributes are not required and are omitted (there is no cloud
        context for an on-prem OT scan, and fabricating one would be wrong). Scanner-specific context
        OCSF has no native field for (scan status, confidence, KEV/EPSS, exposure, ATT&CK-for-ICS,
        STIX intel) rides in the OCSF-sanctioned `unmapped` bag so nothing is lost or misrepresented.
        """
        summary = self.build_summary(log_path)
        if summary is None:
            raise ValueError(f"no check records found for {log_path or self._latest_log()}")

        try:
            from icsscanner import VERSION as _ver
        except Exception:   # noqa: BLE001 - version is cosmetic metadata, never block the export
            _ver = "0"

        path = summary["log_path"]
        out = output_path or path.with_suffix(".ocsf.json")

        metadata = {
            "version": "1.3.0",   # OCSF schema version this document conforms to
            "product": {"name": "icsScanner", "vendor_name": "icsScanner", "version": _ver},
        }
        run_start = next((e for e in summary["run_events"] if e.get("type") == "run_start"), None)
        run_ms = _ocsf_iso_to_ms(run_start.get("timestamp")) if run_start else None
        now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)

        events: list[dict] = []
        for f in summary["findings"]:
            tgt = f.get("target")
            band = (f.get("severity_band") or "").lower()
            desc = f.get("description") or f.get("check_id") or "finding"
            links = f.get("links") or []

            observables = []
            if tgt:
                observables.append({"name": "target.host",
                                    "type_id": _ocsf_observable_type_id(tgt), "value": tgt})
            if f.get("cve_id"):
                # OCSF observable type_id 18 = "CVE Object: uid"
                observables.append({"name": "vulnerability.cve.uid", "type_id": 18,
                                    "value": f["cve_id"]})

            finding_info = {
                "uid": f"{f.get('check_id')}:{tgt}",   # stable per (check, host)
                "title": desc[:200],
                "desc": f.get("description") or desc,
            }
            if links:
                finding_info["src_url"] = links[0].get("url")

            unmapped = {
                "scanner_status": f.get("status"),
                "confidence": f.get("confidence"),
                "protocol": f.get("protocol"),
                "kev": f.get("kev"),
                "kev_ransomware": f.get("kev_ransomware"),
                "epss": f.get("epss"),
                "priority_label": f.get("priority_label"),
                "exposure": f.get("exposure"),
                "mitre_attack_id": f.get("mitre_attack_id"),
                "can_id": f.get("can_id"),
                "destructive": f.get("destructive"),
                "references": [l.get("url") for l in links if l.get("url")] or None,
            }
            if f.get("threat_intel"):
                unmapped["threat_intel"] = f["threat_intel"]
            if f.get("technique_intel"):
                unmapped["technique_intel"] = {
                    "basis": "class-level: technique used against this class of device, not host attribution",
                    **f["technique_intel"],
                }
            if include_evidence and f.get("evidence_hex"):
                unmapped["evidence_hex"] = f["evidence_hex"]
            unmapped = {k: v for k, v in unmapped.items() if v is not None}

            event = {
                "activity_id": 1, "activity_name": "Create",
                "category_uid": 2, "category_name": "Findings",
                "time": _ocsf_iso_to_ms(f.get("timestamp")) or run_ms or now_ms,
                "metadata": metadata,
                "severity_id": _OCSF_SEVERITY_ID.get(band, 0),
                "severity": f.get("severity_band") or "Unscored",
                "status_id": 1, "status": "New",
                "status_detail": f.get("status"),
                "confidence_id": _OCSF_CONFIDENCE_ID.get((f.get("confidence") or "").lower(), 0),
                "message": desc,
                "finding_info": finding_info,
                "observables": observables,
                "resources": [{"name": tgt, "type": "host", "uid": tgt}] if tgt else [],
                "unmapped": unmapped,
            }

            if f.get("cve_id"):
                event["class_uid"] = 2002
                event["class_name"] = "Vulnerability Finding"
                event["type_uid"] = 200201   # class_uid * 100 + activity_id
                cve = {"uid": f["cve_id"]}
                cvss = _ocsf_cvss(f.get("severity_raw"), f.get("severity_score"))
                if cvss:
                    cve["cvss"] = cvss
                vuln = {"cve": cve, "title": desc[:200], "desc": f.get("description") or desc}
                refs = [l.get("url") for l in links if l.get("url")]
                if refs:
                    vuln["references"] = refs
                if f.get("severity_raw"):
                    vuln["severity"] = f["severity_raw"]
                if f.get("kev"):
                    vuln["is_exploit_available"] = True   # on CISA KEV = known exploited in the wild
                event["vulnerabilities"] = [vuln]
            else:
                # No CVE -> Detection Finding (2004); the finding rides in finding_info + message.
                event["class_uid"] = 2004
                event["class_name"] = "Detection Finding"
                event["type_uid"] = 200401
                finding_info["types"] = [f.get("protocol") or "ics"]

            events.append(event)

        out.write_text(json.dumps(events, indent=2, default=str) + "\n", encoding="utf-8")
        return out

    def to_detections_ocsf(self, log_path: Optional[Path] = None,
                           output_path: Optional[Path] = None) -> Path:
        """OCSF 1.3.0 Detection Finding (class 2004) export of the passive observed-activity
        detections -- the machine-readable form of the discovery report's Observed Activity section,
        for SIEM / security-data-lake ingestion. One event per target host, aggregating the
        signatures it matched; the MITRE ATT&CK-for-ICS technique(s) ride in the OCSF `attacks`
        array. Deliberately a Detection Finding, NOT a Vulnerability Finding: a signature match on
        the wire is observed activity, not a confirmed vulnerability, and the finding_info/message
        say so. Raises ValueError if the log holds no detection records.

        This is the pcap/passive-capture counterpart to to_ocsf() (which covers CVE/credential check
        findings); a passive capture usually produces detections, not check findings, so the two
        exports cover different evidence and a capture can legitimately have one without the other."""
        summary = self.build_discovery_summary(log_path)
        dets = (summary or {}).get("detections")
        if not dets or not dets.get("targets"):
            raise ValueError(f"no detection records found for {log_path or self._latest_log()}")

        try:
            from icsscanner import VERSION as _ver
        except Exception:   # noqa: BLE001 - version is cosmetic metadata, never block the export
            _ver = "0"

        path = summary["log_path"]
        out = output_path or path.with_suffix(".detections.ocsf.json")
        metadata = {
            "version": "1.3.0",
            "product": {"name": "icsScanner", "vendor_name": "icsScanner", "version": _ver},
        }
        now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)

        # Per-target observed window, computed from the raw detection rows (target rows don't carry ts).
        window: dict = {}
        for d in dets.get("detections", []):
            ms = _ocsf_iso_to_ms(d.get("ts_iso"))
            if ms is None:
                continue
            w = window.setdefault(d.get("dst"), [ms, ms])
            w[0] = min(w[0], ms)
            w[1] = max(w[1], ms)

        events: list[dict] = []
        for t in dets["targets"]:
            dst = t.get("dst")
            modes = t.get("modes") or []
            checks = t.get("checks") or []
            techs = t.get("techniques") or []
            fts = t.get("finding_types") or []
            # broad == exploitation-class signature, narrow == recon; map to the OCSF severity enum.
            band = "high" if "broad" in modes else "low"
            desc = (f"Observed activity on {dst}: {t.get('count')} detection(s) matching "
                    f"{', '.join(checks) or 'ICS signatures'}"
                    + (f" [{', '.join(fts)}]" if fts else "")
                    + ". Traffic matching a check signature on the wire, not confirmed compromise.")
            observables = []
            if dst:
                observables.append({"name": "dst.host",
                                    "type_id": _ocsf_observable_type_id(dst), "value": dst})
            w = window.get(dst)
            unmapped = {
                "modes": modes or None,
                "checks": checks or None,
                "finding_types": fts or None,
                "detection_count": t.get("count"),
                "identity": t.get("identity") or None,
                "mitre_attack_ids": techs or None,
                "observed_window": ({"start_time": w[0], "end_time": w[1]} if w else None),
                "basis": "observed activity: traffic matching a check signature, not confirmed compromise",
            }
            unmapped = {k: v for k, v in unmapped.items() if v is not None}
            finding_info = {
                "uid": f"detection:{dst}",
                "title": f"Observed ICS activity on {dst}"[:200],
                "desc": desc,
                "types": fts or ["observed-activity"],
            }
            event = {
                "activity_id": 1, "activity_name": "Create",
                "category_uid": 2, "category_name": "Findings",
                "class_uid": 2004, "class_name": "Detection Finding", "type_uid": 200401,
                "time": (w[1] if w else now_ms),
                "metadata": metadata,
                "severity_id": _OCSF_SEVERITY_ID.get(band, 0),
                "severity": "High" if band == "high" else "Low",
                "status_id": 1, "status": "New",
                "message": desc,
                "finding_info": finding_info,
                "observables": observables,
                "resources": [{"name": dst, "type": "host", "uid": dst}] if dst else [],
                "unmapped": unmapped,
            }
            if techs:
                event["attacks"] = [{"technique": {"uid": tid}} for tid in techs]
            events.append(event)

        out.write_text(json.dumps(events, indent=2, default=str) + "\n", encoding="utf-8")
        return out

    def to_detections_sarif(self, log_path: Optional[Path] = None,
                            output_path: Optional[Path] = None) -> Path:
        """SARIF 2.1.0 export of the passive observed-activity detections, one result per (target
        host, matched check). Each result's level is `warning` (broad / exploitation-class) or `note`
        (narrow / recon) -- never `error`, because a signature match is observed activity, not a
        confirmed finding. MITRE ATT&CK for ICS is expressed as a taxonomy + rule relationship, the
        same way to_sarif does it. The pcap/passive counterpart to to_sarif(). Raises ValueError if
        the log holds no detection records."""
        summary = self.build_discovery_summary(log_path)
        dets = (summary or {}).get("detections")
        if not dets or not dets.get("targets"):
            raise ValueError(f"no detection records found for {log_path or self._latest_log()}")

        try:
            from icsscanner import VERSION as _ver
        except Exception:   # noqa: BLE001 - version is cosmetic metadata, never block the export
            _ver = "0"

        path = summary["log_path"]
        out = output_path or path.with_suffix(".detections.sarif")

        # check_id -> technique / finding_type, recovered from the raw detection rows.
        check_tech: dict = {}
        check_ft: dict = {}
        for d in dets.get("detections", []):
            cid = d.get("check_id")
            if not cid:
                continue
            if d.get("mitre"):
                check_tech.setdefault(cid, d["mitre"])
            if d.get("finding_type"):
                check_ft.setdefault(cid, d["finding_type"])

        from core import stix_feed as _stix
        _ATTACK_ICS_GUID = "f8e7d6c5-b4a3-4210-9f8e-7d6c5b4a3210"
        tech_ids = [tid for tid in (dets.get("by_mitre") or {}) if tid]
        taxa: list[dict] = []
        taxon_index: dict[str, int] = {}
        for tid in tech_ids:
            taxon_index[tid] = len(taxa)
            base, _, sub = str(tid).partition(".")
            help_uri = f"https://attack.mitre.org/techniques/{base}/" + (f"{sub}/" if sub else "")
            taxon = {"id": tid, "helpUri": help_uri}
            name = _stix.technique_name(tid)
            if name:
                taxon["name"] = name
            taxa.append(taxon)

        rules: list[dict] = []
        rule_index: dict[str, int] = {}
        results: list[dict] = []
        for t in dets["targets"]:
            dst = t.get("dst")
            modes = t.get("modes") or []
            lvl = "warning" if "broad" in modes else "note"
            for cid in (t.get("checks") or []):
                if cid not in rule_index:
                    rule_index[cid] = len(rules)
                    rule = {
                        "id": cid, "name": cid,
                        "shortDescription": {"text": (check_ft.get(cid) or "observed ICS activity")[:120]},
                        "properties": {"tags": ["ics", "ot", "observed-activity"]},
                    }
                    tid = check_tech.get(cid)
                    if tid:
                        base, _, sub = str(tid).partition(".")
                        rule["helpUri"] = (f"https://attack.mitre.org/techniques/{base}/"
                                           + (f"{sub}/" if sub else ""))
                        rule["properties"]["tags"].append(f"attack/{str(tid).lower()}")
                        rule["properties"]["mitre_attack_id"] = tid
                        ti = taxon_index.get(tid)
                        if ti is not None:
                            rule["relationships"] = [{
                                "target": {
                                    "id": tid, "index": ti,
                                    "toolComponent": {"name": "MITRE ATT&CK for ICS",
                                                      "guid": _ATTACK_ICS_GUID, "index": 0},
                                },
                                "kinds": ["relevant"],
                            }]
                    rules.append(rule)

                props = {
                    "modes": modes,
                    "detection_count": t.get("count"),
                    "mitre_attack_id": check_tech.get(cid),
                    "finding_type": check_ft.get(cid),
                    "identity": t.get("identity") or None,
                    "basis": "observed activity on the wire, not confirmed compromise",
                }
                props = {k: v for k, v in props.items() if v is not None}
                result = {
                    "ruleId": cid, "ruleIndex": rule_index[cid], "level": lvl,
                    "message": {"text": f"Observed activity matching {cid} on {dst}"},
                    "properties": props,
                }
                if dst:
                    result["locations"] = [{
                        "logicalLocations": [{"fullyQualifiedName": dst, "kind": "resource"}],
                    }]
                results.append(result)

        run = {
            "tool": {"driver": {
                "name": "icsScanner",
                "informationUri": "https://github.com/BishopFox/icsscanner",
                "version": _ver,
                "rules": rules,
            }},
            "results": results,
        }
        if taxa:
            run["taxonomies"] = [{
                "name": "MITRE ATT&CK for ICS",
                "guid": _ATTACK_ICS_GUID,
                "organization": "MITRE",
                "informationUri": "https://attack.mitre.org/matrices/ics/",
                "shortDescription": {"text": "MITRE ATT&CK for Industrial Control Systems technique taxonomy."},
                "isComprehensive": False,
                "taxa": taxa,
            }]
        doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [run],
        }
        out.write_text(json.dumps(doc, indent=2, default=str) + "\n", encoding="utf-8")
        return out

    def to_pdf(
        self,
        log_path: Optional[Path] = None,
        output_path: Optional[Path] = None,
        include_evidence: bool = False,
    ) -> Path:
        """PDF of the findings report, for executive / paper delivery (Nessus, Tenable OT and the
        rest all ship one). The PDF is the same report `build_summary` feeds `to_html`, rendered
        with a print-optimized light theme (see _PRINT_STYLE). Rendering uses whatever engine is
        installed (WeasyPrint, headless Chromium, or wkhtmltopdf) so the core stays dependency-light.

        If no renderer is installed, this writes the print-ready HTML next to the intended PDF and
        raises RuntimeError naming it, so the user can render it with any browser's Print to PDF.
        Raises ValueError if no log/records found."""
        summary = self.build_summary(log_path)
        if summary is None:
            raise ValueError(f"no check records found for {log_path or self._latest_log()}")

        path = summary["log_path"]
        out = output_path or path.with_suffix(".pdf")
        html = _render_html(summary, include_evidence=include_evidence, for_print=True)
        try:
            _html_to_pdf(html, out)
        except RuntimeError as e:
            fallback = out.with_suffix(".print.html")
            fallback.write_text(html, encoding="utf-8")
            raise RuntimeError(
                f"{e}. Wrote print-ready HTML to {fallback} -- open it and use the browser's "
                f"Print to PDF.") from e
        return out

    # ── Discovery (core/discovery.py) — a separate aggregation path, not merged into
    # build_summary(). Discovery logs have no check_id at all (only device_discovered/
    # discovery_run_summary events), so they don't fit build_summary()'s check_records filter
    # (`r.get("check_id") and not r.get("type")`) — a device record is exactly the opposite
    # shape. Written 2026-08-25 alongside core/discovery.py.

    def build_discovery_summary(self, log_path: Optional[Path] = None) -> Optional[dict]:
        path = log_path or self._latest_log()
        if not path or not path.exists():
            return None
        records = self._read_records(path)
        devices = [r for r in records if r.get("type") == "device_discovered"]
        run_summary = next((r for r in records if r.get("type") == "discovery_run_summary"), None)
        if not devices and run_summary is None:
            return None

        by_method: dict[str, int] = defaultdict(int)
        for d in devices:
            by_method[d.get("method", "unknown")] += 1

        # Observed-activity section: categorized passive detections logged from a Zeek notice.log,
        # correlated back to the discovered inventory. Deliberately outside the original posture-only
        # design — see core/detections.py. Omitted (None) when the run logged no detections.
        from core.detections import summarize_detections
        detection_records = [r for r in records if r.get("type") == "detection"]
        detections = summarize_detections(detection_records, devices)

        return {
            "log_path": path,
            "devices": devices,
            "total": len(devices),
            "by_method": dict(sorted(by_method.items(), key=lambda kv: -kv[1])),
            "run_summary": run_summary,
            "detections": detections,
        }

    def to_discovery_csv(self, log_path: Optional[Path] = None, output_path: Optional[Path] = None) -> Path:
        """One row per discovered device. Raises ValueError if no discovery records found."""
        summary = self.build_discovery_summary(log_path)
        if summary is None:
            raise ValueError(f"no discovery records found for {log_path or self._latest_log()}")

        path = summary["log_path"]
        out = output_path or path.with_suffix(".csv")
        fields = ["ip", "mac", "vendor", "method", "model", "firmware", "matched_cves",
                  "matched_cve_urls", "first_seen", "last_seen"]

        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for d in summary["devices"]:
                extra = d.get("extra") or {}
                row = {k: d.get(k) for k in fields}
                row["model"] = extra.get("model")
                row["firmware"] = extra.get("firmware")
                cves = extra.get("matched_cves") or []
                row["matched_cves"] = ";".join(cves) if cves else ""
                row["matched_cve_urls"] = ";".join(
                    f"https://nvd.nist.gov/vuln/detail/{c}" for c in cves) if cves else ""
                writer.writerow(row)

        return out

    def to_discovery_html(self, log_path: Optional[Path] = None, output_path: Optional[Path] = None) -> Path:
        """Same calm, cool-toned dark palette as to_html()'s scan report (both are documents a
        user reads after the fact) — the live web UI's amber/relay-panel identity is intentional
        only for the operator's real-time control instrument, not for downloaded reports. See
        web/page.py's own docstring for the full reasoning."""
        summary = self.build_discovery_summary(log_path)
        if summary is None:
            raise ValueError(f"no discovery records found for {log_path or self._latest_log()}")

        path = summary["log_path"]
        out = output_path or path.with_suffix(".html")
        out.write_text(_render_discovery_html(summary), encoding="utf-8")
        return out

    def to_discovery_pdf(self, log_path: Optional[Path] = None, output_path: Optional[Path] = None) -> Path:
        """PDF of the device-inventory discovery report (the passive/pcap/active-scan asset list +
        CPG/NIST alignment), the discovery-side counterpart to to_pdf(). Renders to_discovery_html's
        report with the shared print-optimized light theme and converts through the same renderer
        detection (WeasyPrint, headless Chromium, or wkhtmltopdf), so the core carries no hard PDF
        dependency.

        With no renderer installed, writes the print-ready HTML next to the intended PDF and raises
        RuntimeError naming it. Raises ValueError if no discovery records are found."""
        summary = self.build_discovery_summary(log_path)
        if summary is None:
            raise ValueError(f"no discovery records found for {log_path or self._latest_log()}")

        path = summary["log_path"]
        out = output_path or path.with_suffix(".pdf")
        html = _render_discovery_html(summary, for_print=True)
        try:
            _html_to_pdf(html, out)
        except RuntimeError as e:
            fallback = out.with_suffix(".print.html")
            fallback.write_text(html, encoding="utf-8")
            raise RuntimeError(
                f"{e}. Wrote print-ready HTML to {fallback} -- open it and use the browser's "
                f"Print to PDF.") from e
        return out

    def to_discovery_svg(self, log_path: Optional[Path] = None, output_path: Optional[Path] = None) -> Path:
        """Hand-rolled, dependency-free SVG device map — NOT an inferred network topology (ARP/
        Sparkplug don't reveal who-talks-to-whom), the caption says so explicitly rather than
        overclaiming. Devices on a circle for legibility up to ~30; a grid beyond that."""
        summary = self.build_discovery_summary(log_path)
        if summary is None:
            raise ValueError(f"no discovery records found for {log_path or self._latest_log()}")

        path = summary["log_path"]
        out = output_path or path.with_suffix(".svg")
        out.write_text(_render_discovery_svg(summary), encoding="utf-8")
        return out

    def to_discovery_json(self, log_path: Optional[Path] = None, output_path: Optional[Path] = None) -> Path:
        """Machine-ingestible asset inventory (SIEM/CMDB). One flat object per discovered device with
        the fingerprint-rich fields pulled out of `extra` into named keys (model, firmware, serial,
        product_code, device_type, matched CVEs), plus the full `extra` for anything else. Mirrors
        to_discovery_csv()'s flattening. Raises ValueError if no discovery records found."""
        summary = self.build_discovery_summary(log_path)
        if summary is None:
            raise ValueError(f"no discovery records found for {log_path or self._latest_log()}")

        path = summary["log_path"]
        out = output_path or path.with_suffix(".json")

        devices = []
        for d in summary["devices"]:
            extra = d.get("extra") or {}
            cves = extra.get("matched_cves") or []
            devices.append({
                "ip": d.get("ip"),
                "mac": d.get("mac"),
                "vendor": d.get("vendor"),
                "method": d.get("method"),
                "protocol": extra.get("protocol"),
                "port": extra.get("port"),
                "model": extra.get("model"),
                "firmware": extra.get("firmware"),
                "serial": extra.get("serial"),
                "product_code": extra.get("product_code"),
                "device_type": extra.get("device_type"),
                "vendor_id": extra.get("vendor_id"),
                "matched_cves": cves,
                "matched_cve_urls": [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cves],
                "first_seen": d.get("first_seen"),
                "last_seen": d.get("last_seen"),
                "extra": extra,
            })

        doc = {
            "schema": "icsscanner-discovery-inventory/1",
            "total": summary["total"],
            "by_method": summary["by_method"],
            "detections": summary.get("detections"),
            "devices": devices,
        }
        out.write_text(json.dumps(doc, indent=2, default=str) + "\n", encoding="utf-8")
        return out


def _render_html(summary: dict, include_evidence: bool, for_print: bool = False) -> str:
    print_style = _PRINT_STYLE if for_print else ""
    def esc(s) -> str:
        if s is None:
            return ""
        return (
            str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    run_start = next((e for e in summary["run_events"] if e.get("type") == "run_start"), None)
    run_end = next((e for e in summary["run_events"] if e.get("type") == "run_end"), None)
    aliveness_failures = [e for e in summary["run_events"] if e.get("type") == "aliveness_failure"]
    credential_errors = [e for e in summary["run_events"] if e.get("type") == "credential_error"]

    meta_rows = ""
    if run_start:
        meta_rows += (
            f"<tr><th>Targets</th><td>{esc(run_start.get('target_count'))} "
            f"({esc(', '.join(run_start.get('targets', [])))})</td></tr>"
            f"<tr><th>Checks</th><td>{esc(run_start.get('check_count'))} across protocols: "
            f"{esc(', '.join(run_start.get('protocols', [])))}</td></tr>"
            f"<tr><th>Destructive mode</th><td>{esc(run_start.get('include_destructive'))}</td></tr>"
        )
    if run_end:
        meta_rows += f"<tr><th>Duration</th><td>{esc(round(run_end.get('duration_s', 0), 2))}s</td></tr>"
        aborted = [t for t in run_end.get("targets", []) if t.get("outcome") == "aborted_early"]
        if aborted:
            meta_rows += (
                f"<tr><th>Aborted targets</th><td>{esc(', '.join(t['target'] for t in aborted))} "
                f"— see Diagnostics below</td></tr>"
            )

    diagnostics_html = ""
    if aliveness_failures or credential_errors:
        rows = ""
        for e in aliveness_failures:
            rows += (
                f"<tr><td>aliveness_failure</td><td>{esc(e.get('target'))}</td>"
                f"<td>target stopped responding after check "
                f"<code>{esc(e.get('triggering_check_id'))}</code> (index {esc(e.get('check_index'))}), "
                f"waited {esc(e.get('waited_s'))}s — {esc(e.get('aborted_check_count'))} "
                f"remaining check(s) skipped</td></tr>"
            )
        for e in credential_errors:
            rows += f"<tr><td>credential_error</td><td>—</td><td>{esc(e.get('error'))}</td></tr>"
        diagnostics_html = f"""
        <div class="panel">
          <h3>Diagnostics</h3>
          <table><tr><th>Event</th><th>Target</th><th>Detail</th></tr>{rows}</table>
        </div>"""

    def rollup_table(title: str, data: dict) -> str:
        if not data:
            return ""
        rows = "".join(f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>" for k, v in data.items())
        return f'<div class="panel"><h3>{esc(title)}</h3><table>{rows}</table></div>'

    findings_rows = ""
    for f in summary["findings"]:
        cve = f["cve_id"] or f["can_id"] or "n/a"
        # Both links are constructed (not fetched/guessed) from the CVE id: NVD detail + the
        # authoritative MITRE CVE record. Per-vendor advisory URLs stay a per-check research backfill.
        cve_cell = (
            f'<a href="https://nvd.nist.gov/vuln/detail/{esc(f["cve_id"])}" target="_blank">{esc(f["cve_id"])}</a>'
            f' <a href="https://www.cve.org/CVERecord?id={esc(f["cve_id"])}" target="_blank" '
            f'class="src-mini" title="MITRE CVE record">MITRE</a>'
            if f["cve_id"] else esc(cve)
        )
        # Exploitability signal (CISA KEV / FIRST EPSS) — known-exploited and high-EPSS CVEs are the
        # ones to act on first; findings are already sorted by this.
        if f.get("kev"):
            cve_cell += (' <span class="kev-badge" title="On the CISA Known Exploited Vulnerabilities '
                         'catalog">KEV' + (' — ransomware' if f.get("kev_ransomware") else '') + '</span>')
        if f.get("epss") is not None and f["epss"] >= 0.01:  # suppress negligible-probability noise
            cve_cell += f' <span class="epss-badge" title="FIRST EPSS exploit probability">EPSS {f["epss"]:.0%}</span>'
        refs_cell = "<br>".join(
            f'<a href="{esc(l["url"])}" target="_blank" rel="noopener">{esc(l["label"])}</a>'
            for l in f.get("links", [])
        ) or "—"
        destructive_badge = '<span class="destructive-tag">destructive</span>' if f["destructive"] else ""
        status_class = "status-confirmed" if f["status"] == "confirmed" else "status-pending"
        evidence_cell = f"<td><code>{esc((f.get('evidence_hex') or '')[:80])}</code></td>" if include_evidence else ""
        score = f["severity_score"]
        score_suffix = f" ({esc(score)})" if score is not None else ""
        findings_rows += (
            f'<tr><td class="{status_class}">{esc(f["status"])}</td>'
            f"<td>{esc(f['check_id'])} {destructive_badge}</td>"
            f"<td>{cve_cell}</td><td>{esc(f['severity_band'])}{score_suffix}</td>"
            f"<td>{esc(f['confidence'])}</td><td>{esc(f['protocol'])}</td>"
            f"<td>{esc(f.get('mitre_attack_id') or '—')}</td><td>{esc(f['target'])}</td>"
            f"<td>{esc(f['description'])}</td><td>{refs_cell}</td>{evidence_cell}</tr>"
        )
    evidence_header = "<th>Evidence (hex, truncated)</th>" if include_evidence else ""

    # Threat-intel-by-device panel (only when an offline STIX bundle produced context). CVE-level and
    # technique-level signals are shown in separate columns; the technique-level column is labeled a
    # class signal, never attribution of the host to a named actor.
    device_intel_html = ""
    di_rows = ""
    for d in (summary.get("device_intel") or []):
        badges = ""
        if d["kev"]:
            badges += ' <span class="kev-badge">KEV</span>'
        if d["max_epss"] is not None and d["max_epss"] >= 0.01:
            badges += f' <span class="epss-badge">EPSS {d["max_epss"]:.0%}</span>'
        cve_lvl = ", ".join((d["actors"] or []) + (d["campaigns"] or []) + (d["malware"] or [])) or "—"
        ttp_lvl = ", ".join((d["ttp_actors"] or []) + (d["ttp_campaigns"] or []) + (d["ttp_malware"] or [])) or "—"
        techs = ", ".join(d["techniques"] or []) or "—"
        di_rows += (
            f"<tr><td>{esc(d['target'])}{badges}</td>"
            f"<td>{esc(', '.join(d['cves']) or '—')}</td>"
            f"<td>{esc(cve_lvl)}</td>"
            f"<td>{esc(techs)}</td>"
            f"<td>{esc(ttp_lvl)}</td></tr>"
        )
    if di_rows:
        device_intel_html = f"""
  <div class="panel">
    <h3>Threat intel by device <span class="src-mini">(offline STIX bundle)</span></h3>
    <table>
      <tr><th>Device</th><th>CVEs</th><th>CVE-linked actors / campaigns / malware</th>
        <th>ATT&amp;CK techniques</th><th>Technique-level (class signal, not attribution)</th></tr>
      {di_rows}
    </table>
  </div>"""

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>icsScanner Report — {esc(summary['log_path'].name)}</title>
<style>
  :root {{
    --bg: #0f1115; --panel: #171a21; --border: #2a2f3a; --text: #e6e8eb; --muted: #9aa4b2;
    --accent: #4f8cff; --danger: #e5484d; --ok: #3dd68c;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    background: var(--bg); color: var(--text); font-family: -apple-system, Segoe UI, Roboto, sans-serif;
    max-width: 1100px; margin: 0 auto; padding: 24px 16px 64px;
  }}
  h1 {{ font-size: 1.4rem; margin-bottom: 4px; }}
  h3 {{ font-size: 1rem; margin: 0 0 10px; }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  th, td {{ text-align: left; border-bottom: 1px solid var(--border); padding: 6px 8px; vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; }}
  .status-confirmed {{ color: var(--danger); font-weight: 600; }}
  .status-pending {{ color: var(--muted); }}
  .destructive-tag {{ color: var(--danger); font-size: 0.72rem; border: 1px solid var(--danger); border-radius: 4px; padding: 0 4px; }}
  .kev-badge {{ color: #111; background: var(--danger); font-size: 0.68rem; font-weight: 700; border-radius: 4px; padding: 0 5px; white-space: nowrap; }}
  .epss-badge {{ color: var(--muted); font-size: 0.68rem; border: 1px solid var(--border); border-radius: 4px; padding: 0 5px; white-space: nowrap; }}
  .src-mini {{ font-size: 0.66rem; color: var(--muted); }}
  a {{ color: var(--accent); }}
  code {{ font-family: ui-monospace, SFMono-Regular, monospace; }}
</style>
{print_style}
</head>
<body>
  <h1>icsScanner Report</h1>
  <p style="color: var(--muted);">{esc(summary['log_path'].name)}</p>

  <div class="panel">
    <h3>Run Summary</h3>
    <table>
      <tr><th>Total checks</th><td>{summary['total']}</td></tr>
      <tr><th>Confirmed</th><td class="status-confirmed">{summary['confirmed']}</td></tr>
      <tr><th>Fingerprint-only</th><td>{summary['fingerprint_only']}</td></tr>
      <tr><th>Errors</th><td>{summary['errors']}</td></tr>
      {meta_rows}
    </table>
  </div>

  {diagnostics_html}
  {rollup_table("By Protocol", summary["by_protocol"])}
  {rollup_table("Confirmed-Finding Confidence Breakdown", summary["by_confidence"])}
  {rollup_table("Confirmed-Finding Severity Breakdown", summary["by_severity"])}
  {device_intel_html}
  <div class="panel">
    <h3>Findings (confirmed + fingerprint-only)</h3>
    <table>
      <tr><th>Status</th><th>Check</th><th>CVE/CAN</th><th>Severity</th><th>Confidence</th>
        <th>Protocol</th><th>ATT&amp;CK</th><th>Target</th><th>Description</th><th>References</th>{evidence_header}</tr>
      {findings_rows}
    </table>
  </div>
</body>
</html>
"""


def _esc(s) -> str:
    if s is None:
        return ""
    return (
        str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _render_discovery_html(summary: dict, for_print: bool = False) -> str:
    """Same cool-toned dark palette as _render_html() above — deliberately, not by omission. See
    ScanReporter.to_discovery_html()'s docstring for why. for_print injects the shared print/PDF
    light-theme block (_PRINT_STYLE), used by to_discovery_pdf()."""
    print_style = _PRINT_STYLE if for_print else ""
    rows = "".join(
        f"<tr><td>{_esc(d.get('ip'))}</td><td>{_esc(d.get('mac')) or '&mdash;'}</td>"
        f"<td>{_esc(d.get('vendor'))}</td><td>{_esc(d.get('method'))}</td>"
        f"<td>{_esc(d.get('first_seen'))}</td><td>{_esc(d.get('last_seen'))}</td></tr>"
        for d in summary["devices"]
    ) or '<tr><td colspan="6"><i>No devices discovered in this window.</i></td></tr>'

    method_rows = "".join(
        f"<tr><td>{_esc(k)}</td><td>{v}</td></tr>" for k, v in summary["by_method"].items()
    )

    detections_html = ""
    if summary.get("detections"):
        from core.detections import render_detections_html
        detections_html = render_detections_html(summary["detections"])

    from core.cpg import cpg_alignment, render_cpg_html
    cpg_html = render_cpg_html(cpg_alignment(devices=summary.get("devices"),
                                             detections=summary.get("detections")))

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>icsScanner Discovery Report — {_esc(summary['log_path'].name)}</title>
<style>
  :root {{
    --bg: #0f1115; --panel: #171a21; --border: #2a2f3a; --text: #e6e8eb; --muted: #9aa4b2;
    --accent: #4f8cff; --danger: #e5484d; --ok: #3dd68c;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    background: var(--bg); color: var(--text); font-family: -apple-system, Segoe UI, Roboto, sans-serif;
    max-width: 1000px; margin: 0 auto; padding: 24px 16px 64px;
  }}
  h1 {{ font-size: 1.4rem; margin-bottom: 4px; }}
  h3 {{ font-size: 1rem; margin: 0 0 10px; }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  th, td {{ text-align: left; border-bottom: 1px solid var(--border); padding: 6px 8px; vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; }}
  .note {{ color: var(--muted); font-size: 0.82rem; }}
  .cpg-yes {{ color: var(--ok); font-size: 0.72rem; font-weight: 600; border: 1px solid var(--ok); border-radius: 4px; padding: 0 5px; }}
</style>
{print_style}
</head>
<body>
  <h1>icsScanner Discovery Report</h1>
  <p style="color: var(--muted);">{_esc(summary['log_path'].name)}</p>

  <div class="panel">
    <h3>Summary</h3>
    <table><tr><th>Devices found</th><td>{summary['total']}</td></tr></table>
  </div>

  <div class="panel"><h3>By Discovery Method</h3><table>{method_rows}</table></div>

  <div class="panel">
    <h3>Discovered Devices</h3>
    <p class="note">A device map, not an inferred network topology — ARP/Sparkplug traffic
    reveals which hosts are present, not who talks to whom.</p>
    <table>
      <tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Method</th><th>First seen</th><th>Last seen</th></tr>
      {rows}
    </table>
  </div>
  {detections_html}
  {cpg_html}
</body>
</html>
"""


def _render_discovery_svg(summary: dict) -> str:
    """Hand-rolled, dependency-free device map. Circle layout up to ~30 devices for legibility;
    a grid beyond that. Colored by discovery method, matching web/page.py's method-dot palette
    (amber=active ARP, muted steel=passive ARP, teal=Sparkplug B) so the live UI and this
    downloaded artifact read as the same visual language."""
    import math

    devices = summary["devices"]
    method_colors = {
        "arp_active": "#ffb020",
        "arp_passive": "#8d8a76",
        "sparkplug_b": "#3ecfb8",
        "micom_courier_active": "#c77dff",
        "factorytalk_rna_active": "#ff7a7a",
    }
    width = 800
    n = len(devices)
    nodes = []

    if n == 0:
        height = 200
        nodes.append(
            f'<text x="{width/2}" y="{height/2}" fill="#8d8a76" font-family="monospace" '
            f'font-size="14" text-anchor="middle">No devices discovered in this window.</text>'
        )
    elif n <= 30:
        height = 800
        cx, cy = width / 2, height / 2
        radius = min(width, height) / 2 - 90
        for i, d in enumerate(devices):
            angle = 2 * math.pi * i / n
            x = cx + radius * math.cos(angle)
            y = cy + radius * math.sin(angle)
            color = method_colors.get(d.get("method"), "#e8e4d6")
            label = f"{d.get('ip', '?')} ({d.get('vendor', 'unknown')})"
            nodes.append(
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="9" fill="{color}" stroke="#0b0c09" stroke-width="1.5"/>'
                f'<text x="{x:.1f}" y="{y + 22:.1f}" fill="#e8e4d6" font-family="monospace" '
                f'font-size="11" text-anchor="middle">{_esc(label)}</text>'
            )
        nodes.append(f'<circle cx="{cx}" cy="{cy}" r="6" fill="#ffb020"/>')
        nodes.append(
            f'<text x="{cx}" y="{cy - 14}" fill="#ffb020" font-family="monospace" '
            f'font-size="12" text-anchor="middle">THIS HOST</text>'
        )
    else:
        cols = math.ceil(math.sqrt(n))
        spacing_x = (width - 80) / cols
        spacing_y = 60
        height = 100 + math.ceil(n / cols) * spacing_y
        for i, d in enumerate(devices):
            col, row = i % cols, i // cols
            x = 40 + col * spacing_x + spacing_x / 2
            y = 70 + row * spacing_y
            color = method_colors.get(d.get("method"), "#e8e4d6")
            nodes.append(
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="7" fill="{color}"/>'
                f'<text x="{x:.1f}" y="{y + 16:.1f}" fill="#e8e4d6" font-family="monospace" '
                f'font-size="9" text-anchor="middle">{_esc(d.get("ip", "?"))}</text>'
            )

    legend = (
        '<g font-family="monospace" font-size="11">'
        '<circle cx="20" cy="20" r="6" fill="#ffb020"/><text x="34" y="24" fill="#e8e4d6">active ARP</text>'
        '<circle cx="150" cy="20" r="6" fill="#8d8a76"/><text x="164" y="24" fill="#e8e4d6">passive ARP</text>'
        '<circle cx="290" cy="20" r="6" fill="#3ecfb8"/><text x="304" y="24" fill="#e8e4d6">Sparkplug B</text>'
        "</g>"
    )
    caption = (
        f'<text x="{width/2}" y="{height - 12}" fill="#8d8a76" font-family="monospace" '
        f'font-size="10" text-anchor="middle">Device map from observed ARP/Sparkplug traffic '
        f"&#8212; not an inferred network topology (who talks to whom is not derivable from this data).</text>"
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">'
        f'<rect width="{width}" height="{height}" fill="#0b0c09"/>'
        f"{legend}{''.join(nodes)}{caption}"
        f"</svg>"
    )
