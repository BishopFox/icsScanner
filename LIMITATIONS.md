# What icsScanner does and does not establish

icsScanner is a discovery and CVE-correlation tool, not an exploitation or compliance tool. This
page states plainly where its findings stop, so they are read for what they are. It is the companion
to [COVERAGE.md](COVERAGE.md) (what the tool can identify and check) and the
[ROADMAP.md](ROADMAP.md) principles.

## Identification is inventory-grade

Most checks establish that a device is a member of an affected product family — the right vendor,
model, protocol, and often firmware — not that the specific unit in front of you is exploitable. A
finding means "this device matches the profile of a published issue," which is a reason to
investigate and patch, not a demonstrated compromise. Severity reflects the documented impact of the
CVE, not a confirmed exploit against your target. Nothing in the repository depends on an undisclosed
vulnerability, and no check attempts exploitation.

## Version suppression is deliberately narrow

When a CVE has a clean, dotted-numeric affected or fixed range and the device reports its firmware in
the same scheme, icsScanner suppresses the finding on out-of-range firmware. That is the only case it
acts on. ICS firmware versions are frequently not clean semver — service packs, build suffixes, and
mixed schemes within one product line — and comparing those numerically is unsafe, so the gate leaves
them **uncompared** rather than risk suppressing a real finding. A device whose firmware cannot be
parsed into the published scheme is reported as possibly affected, never silently cleared. In
practice version-precision therefore applies to a minority of the CVE corpus; the rest are reported
at the inventory grade above.

## Some CVE classes are out of scope by design

icsScanner checks network-reachable device services. It does not and will not check issues whose
vulnerable component is not such a service. These are marked in the corpus (and listed in the web
UI's "Out of Scope" view) rather than left looking unfinished:

- **Engineering, design, or desktop software** — a bug in a PC configuration tool, a CAD or
  simulation package, a licensing manager, or an installer is not reachable by a network scanner of
  the device.
- **Local- or physical-only issues** — anything that requires local login, a serial console, a
  front-panel keypad, or physical presence. A local attack vector (CVSS AV:L/AV:P) is not remotely
  detectable or triggerable.
- **Credentials that cannot be automated** — a verified default credential whose login cannot be
  driven safely or unambiguously (unknown form fields, a per-device derived secret, a proprietary
  protocol with no executor). These are documented in the "Not Automatable" view as reference.

A credential-based issue is also version-agnostic: a firmware that changes a factory default does not
un-expose a device still running the old one, so those are never version-suppressed.

## Passive mode sees only what the capture contains

Zero-transmit discovery reads a SPAN/mirror port, a TAP, or a pcap. A device that never speaks on the
observed segment during the capture window is not seen, and a protocol that is present but not among
the parsers in COVERAGE.md is not identified. Passive identification is bounded by the traffic, not
by the full device population.

## A baseline deviation is an indicator to review

The communication baseline (`discover sniff --comm-baseline`) flags a flow that departs from a learned
profile: a new talker, a new service port, off-hours activity, a packet-rate spike. A departure is an
anomaly to review before drawing any conclusion, and it is meaningful only against a baseline learned
on a stable segment. Churn in the host set, or a one-off reference capture, produces new-flow reports
that carry no information. The flagged deviations have no ATT&CK-for-ICS technique id, and there is no
never-seen function/command signal yet. Both wait on a per-packet command decoder that reads the
specific engineering or control operation inside a frame, which the identity parsers skip. Until then
the baseline shows who talked and on which port, and says nothing about what was commanded.

## "Tested" is not "validated against hardware"

In COVERAGE.md, a probe or parser marked tested has its parse logic pinned by a unit test against a
representative frame. That guards against regressions; it is not a claim that the probe was confirmed
against a live device or a real capture. Several protocols have been validated against real captures,
but broad live-hardware validation is ongoing roadmap work, not a finished state.

## Active probing still touches the device

Active identity probing is safe by default and read-only in intent, but it does open a connection and
exchange protocol messages with the target. Only the zero-transmit passive mode guarantees nothing is
put on the wire. Any check that writes to a device or attempts a login is opt-in, behind an explicit
consent gate. Coordinate with the operators of any OT network before active scanning.

## It complements, not replaces, other sources

icsScanner is one input. It does not replace authenticated asset management, a maintained CMDB, or
reading the vendor's own advisories and firmware notes. Treat its correlated findings as a prompt to
confirm against those authoritative sources, especially before acting on severity.
