"""Passive communication baseline — learn a per-asset flow profile from a reference capture, then
flag deviations in a later monitor capture. Zero transmit; deterministic and explainable.

This is the flow-level companion to core/baseline.py (which diffs the asset INVENTORY: new device,
MAC change, new protocol-per-asset, new segment). This module tracks what core/baseline.py cannot,
because it needs per-packet flow data the DiscoveredDevice inventory does not carry: who talks to
whom (peer relationships), which service ports an asset is contacted on, the hours it is active, and
a packet-rate band. OT traffic is regular enough -- fixed peer sets, periodic polling, stable service
ports -- that a plain set-difference against a learned baseline is a meaningful anomaly signal without
any statistical model.

Lifecycle mirrors BehavioralTracker: construct, feed(pkt, ts) per packet during a capture, then either
save() the learned profile (learn mode: no baseline passed) or emit() the deviations (evaluate mode: a
loaded baseline passed). Deviations are reported for KNOWN assets only -- a brand-new asset or a new
protocol-per-asset is core/baseline.py's job, so this module does not double-report them.

Signals:
  new_talker   -- a source never seen contacting a known asset in the baseline.
  new_service  -- a transport/port an asset was never contacted on in the baseline.
  off_hours    -- a known asset active in an hour-of-day (UTC) it was never active in.
  volumetric   -- an asset's peak packets-per-window exceeds its baseline peak by `rate_factor`.
  new_command  -- a decoded protocol control action (write, mode change, program/firmware download,
                  restart) sent to a known asset that it never received during the baseline. This
                  separates a routine write to a PLC (in the baseline) from a control action that is
                  new for that asset, and it carries the matched check's ATT&CK-for-ICS id.

The first four signals build from decap()'s packet dict alone (src_ip/dst_ip/l4/dport/ts) and carry no
ATT&CK id: a new talker or a volumetric burst is an anomaly indicator, not a named adversary technique,
so `mitre` is left empty rather than guessed. (A volumetric flood to a control asset is the one
plausible map, to T0814 Denial of Service, but a burst is not necessarily a DoS, so it is not asserted.)
new_command instead needs the native matcher (core/detect_match build_matchers / match_frame, armed by
--detections): each per-packet detection is a protocol command decoded from a public-spec byte pattern,
keyed to the asset it was sent to, with the check's ATT&CK id attached, so the id is read from the live
detection and never guessed. observe_detections() feeds those in. Without the matcher the command layer
is simply absent -- commands_tracked stays false and no new_command is emitted, so a baseline learned
without detection never produces a false new-command flag against a monitor run that has it.

Baseline file = JSON:
  {"generated", "window_s", "commands_tracked": bool,
   "assets": {ip: {"peers": [...], "services": ["tcp/502", ...], "hours": [0..23],
                   "peak_rate": int, "commands": ["candidate-s7comm-...", ...]}}}
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from core.detections import Detection

# Common ICS/OT service ports, used only to label an asset a "control asset" so a new talker or new
# service to it reads as more notable in the message. Not safety-critical and not exhaustive.
_ICS_PORTS = {
    102, 502, 789, 1089, 1091, 1911, 1962, 2004, 2222, 2404, 2455, 4000, 4840, 4911, 5006, 5007,
    5094, 5562, 9600, 10124, 18245, 18246, 20000, 20547, 34962, 34963, 34964, 44818, 48898, 48899,
}


def _hour(ts: float) -> int:
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).hour
    except (OverflowError, OSError, ValueError):
        return 0


class CommBaselineTracker:
    """Learn (no baseline) or evaluate (baseline given) a per-asset communication profile.

    rate_factor: an asset's monitor peak packets-per-window must exceed baseline_peak * rate_factor
    (and the baseline peak must be > 0) to flag volumetric. window: seconds per rate bucket.
    """

    def __init__(self, baseline: Optional[dict] = None, rate_factor: float = 4.0,
                 window: float = 10.0, ics_ports: Optional[set] = None):
        self.learn = baseline is None
        self.base_assets = (baseline or {}).get("assets") or {}
        self.window = float(window) if window else 10.0
        self.rate_factor = float(rate_factor)
        self.ics_ports = set(ics_ports) if ics_ports is not None else set(_ICS_PORTS)
        # asset ip -> accumulating profile
        self.prof: dict = {}
        self.base_commands_tracked = bool((baseline or {}).get("commands_tracked"))
        self.commands_tracked = False
        self._cmd_mitre: dict = {}   # check_id -> ATT&CK id, from the detections observed this run

    def _asset(self, ip: str) -> dict:
        return self.prof.setdefault(ip, {"peers": set(), "services": set(), "hours": set(),
                                         "buckets": {}, "last_ts": 0.0, "ports": set(),
                                         "commands": set()})

    def feed(self, pkt: dict, ts) -> None:
        l4 = pkt.get("l4")
        if l4 not in ("tcp", "udp"):
            return
        src, dst = pkt.get("src_ip"), pkt.get("dst_ip")
        if not src or not dst:
            return
        t = float(ts) if ts else 0.0
        a = self._asset(dst)
        a["peers"].add(src)
        dport = pkt.get("dport")
        if dport is not None:
            a["services"].add(f"{l4}/{dport}")
            a["ports"].add(int(dport))
        if t:
            a["hours"].add(_hour(t))
            a["last_ts"] = max(a["last_ts"], t)
        bucket = int(t // self.window)
        a["buckets"][bucket] = a["buckets"].get(bucket, 0) + 1

    def observe_detections(self, detections) -> None:
        """Record the protocol commands decoded on this capture, keyed by the asset each was sent to.
        Fed the match_frame() output per packet when the native matcher is armed; a no-op otherwise.
        This is the command layer the flow signals defer to: in evaluate mode it lets emit() flag a
        control command a known asset never received in the baseline, carrying that command's ATT&CK id
        (taken from the live detection, so it is never guessed)."""
        for det in detections or []:
            cid = getattr(det, "check_id", None)
            dst = getattr(det, "dst", None)
            if not cid or not dst:
                continue
            self.commands_tracked = True
            self._asset(dst)["commands"].add(cid)
            mitre = getattr(det, "mitre", "") or ""
            if mitre and cid not in self._cmd_mitre:
                self._cmd_mitre[cid] = mitre

    @staticmethod
    def _peak(buckets: dict) -> int:
        return max(buckets.values()) if buckets else 0

    def profile(self) -> dict:
        """The learned profile, JSON-serializable (sets -> sorted lists; rate buckets -> peak)."""
        assets = {}
        for ip, a in self.prof.items():
            assets[ip] = {
                "peers": sorted(a["peers"]),
                "services": sorted(a["services"]),
                "hours": sorted(a["hours"]),
                "peak_rate": self._peak(a["buckets"]),
                "commands": sorted(a.get("commands") or ()),
            }
        return {"generated": datetime.now(timezone.utc).isoformat(),
                "window_s": self.window, "commands_tracked": self.commands_tracked,
                "assets": assets}

    def save(self, path: str) -> int:
        """Write the learned profile. Returns the asset count."""
        prof = self.profile()
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(prof, fh, indent=2)
        return len(prof["assets"])

    def _is_control(self, base_entry: dict) -> bool:
        for svc in base_entry.get("services") or []:
            try:
                if int(str(svc).split("/")[-1]) in self.ics_ports:
                    return True
            except ValueError:
                continue
        return False

    def emit(self) -> list:
        """Evaluate the accumulated monitor profile against the loaded baseline; return one Detection
        per deviation. Empty in learn mode, or when the monitor matches the baseline (no false
        positives on a quiet, unchanged segment). Only KNOWN baseline assets are evaluated; a new
        asset or a new protocol-per-asset is core/baseline.py's responsibility."""
        if self.learn or not self.base_assets:
            return []
        out: list = []
        for ip, a in self.prof.items():
            base = self.base_assets.get(ip)
            if not base:
                continue   # unknown asset -> asset-inventory baseline handles it, not this module
            control = self._is_control(base)
            tag = " (control asset)" if control else ""
            ts = a["last_ts"]
            base_peers = set(base.get("peers") or [])
            base_services = set(base.get("services") or [])
            base_hours = set(base.get("hours") or [])
            base_peak = int(base.get("peak_rate") or 0)

            for src in sorted(a["peers"] - base_peers):
                out.append(self._det(ts, src, ip, "new_talker", "reconnaissance",
                                     f"new talker {src} -> {ip}{tag}"))
            for svc in sorted(a["services"] - base_services):
                out.append(self._det(ts, ip, ip, "new_service", "reconnaissance",
                                     f"new service {svc} on {ip}{tag}", app=svc))
            new_hours = sorted(_h for _h in a["hours"] if _h not in base_hours)
            if new_hours:
                out.append(self._det(ts, ip, ip, "off_hours", "",
                                     f"{ip} active in new hour(s) UTC {new_hours}{tag}"))
            peak = self._peak(a["buckets"])
            if base_peak > 0 and peak > base_peak * self.rate_factor:
                out.append(self._det(ts, ip, ip, "volumetric", "attack_activity",
                                     f"traffic to {ip} peaked {peak}/{self.window:g}s vs baseline "
                                     f"{base_peak}/{self.window:g}s (>x{self.rate_factor:g}){tag}"))
            # Command-level signal: only when both the baseline and this run decoded commands (the
            # native matcher was armed for each), so a detection-less baseline never flags here.
            if self.base_commands_tracked and self.commands_tracked:
                base_commands = set(base.get("commands") or [])
                for cmd in sorted((a.get("commands") or set()) - base_commands):
                    out.append(self._det(ts, ip, ip, "new_command", "attack_activity",
                                         f"control command {cmd} to {ip} not seen in baseline{tag}",
                                         mitre=self._cmd_mitre.get(cmd, "")))
        return out

    @staticmethod
    def _det(ts, src, dst, kind, finding_type, detail, app="", mitre=""):
        return Detection(
            ts=ts, src=src, dst=dst,
            note=f"ICS_Scanner::ICS_baseline_{kind}",
            check_id=f"comm_baseline_{kind}", mode="baseline",
            # flow signals carry no ATT&CK id (anomaly indicator); new_command carries the matched
            # check's id, read from the live detection (see module docstring).
            app_protocol=app, mitre=mitre,
            finding_type=finding_type,
            msg=f"ICS-SCANNER BASELINE - {detail}",
        )


def load_comm_baseline(path: str) -> Optional[dict]:
    """Load a communication baseline, or None (never raises) if absent/unreadable/malformed."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) and "assets" in data else None
    except (OSError, ValueError):
        return None
