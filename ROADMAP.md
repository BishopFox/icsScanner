# icsScanner roadmap

icsScanner is a safety-first discovery and vulnerability-correlation tool for ICS/OT
networks. This document describes where the project is today and where it is going. It is
a statement of direction, not a commitment to dates: items move as coordinated-disclosure
timelines and field validation dictate.

## Principles

These do not change, and they shape every item below.

- **Safety first.** Active scanning defaults to passive fingerprinting. Any check that
  writes to a device or attempts a login is opt-in, behind an explicit consent gate. A
  zero-transmit passive mode reads a SPAN/mirror port, TAP, or pcap and never puts a
  packet on the wire.
- **Conservative, verified detection.** Signatures are derived from captured bytes, not
  written from memory, and are tested against benign OT traffic so they do not fire on
  normal engineering activity. Findings state what was observed and are explicit about
  what is not claimed.
- **Coordinated disclosure.** Only checks for public or vendor-fixed issues are included
  in this repository. Nothing here depends on an undisclosed vulnerability.

## Current status (0.3.x)

Working today:

- Three operating modes: active scan (safety-first, consent-gated), passive zero-transmit
  discovery (SPAN/TAP/pcap, or ingest from an existing Zeek/ICSNPP sensor), and Malcolm
  interop (read a running Malcolm's asset inventory and push correlated CVE findings back
  into its dashboards).
- Native identification across many ICS protocols in both modes. The active probe set and the
  passive parser set have been brought to a common protocol coverage, so a device that speaks an
  asymmetric protocol is no longer seen by only one mode. Passive coverage includes link-layer
  fieldbus, substation, and timing protocols (EtherCAT, PROFINET-DCP, GOOSE, Sampled Values, and
  PTP/IEEE 1588 with grandmaster identity from Announce messages) that have no IP port and are
  visible only to a capture, plus broker-less OPC UA PubSub (UADP) publishers, distinct from the
  OPC UA client/server probe. Several protocols are validated against real packet captures; the full
  matrix and its per-protocol test status are in [COVERAGE.md](COVERAGE.md).
- A check corpus with CVE / KEV / EPSS correlation and conservative severity.
- Finding prioritization that weights a correlated CVE by CISA KEV, FIRST EPSS, and OT-context
  exposure (a confirmed finding on a reachable service ranks above a fingerprint-only one, as a
  tiebreak under KEV/EPSS/CVSS, never overriding it), with the ATT&CK-for-ICS technique on every
  finding and every generated detection, and optional offline STIX 2.1 bundle ingest (file-based,
  no TAXII) to tag a CVE with public advisory and campaign context.
- Detection export (Sigma, Splunk ESCU, Suricata, Zeek) generated from the check corpus
  and gated against benign traffic.
- A command-line interface, a localhost web UI, and reporting (HTML, CSV, JSON, SARIF 2.1.0,
  OCSF 1.3.0, and PDF) with CISA CPG and NIST CSF mapping, and a run-to-run diff of what appeared,
  changed, or cleared since the last scan.
- A packaged install (pyproject, console entry point) with continuous integration.
- A detection coverage matrix ([COVERAGE.md](COVERAGE.md), generated from the code by
  `scripts/coverage_matrix.py`) and a limitations page ([LIMITATIONS.md](LIMITATIONS.md))
  stating plainly what the tool does and does not establish.
- Operator documentation: a quickstart and troubleshooting ([04-USAGE-GUIDE.md](04-USAGE-GUIDE.md)),
  runnable worked examples with a shipped sample capture ([EXAMPLES.md](EXAMPLES.md)), and an
  authorization-and-scope guide ([AUTHORIZATION.md](AUTHORIZATION.md)).

## Near-term: toward 1.0

With the active/passive coverage pass complete, the near-term work is precision and polish rather
than new coverage.

- **Version-precise CVE correlation.** The version-comparison gate exists and fails safe,
  and affected/fixed ranges are backfilled wherever a clean dotted-numeric range is
  published — turning "possibly affected" inventory into a firmware-precise finding in
  those cases. By nature this reaches a minority of the CVE corpus: the rest stay
  version-agnostic (a default-credential issue a firmware update does not un-expose, or a
  CVE with no clean published range), and a further group is marked out of scope where the
  vulnerable component is engineering/design software or a local-only issue rather than a
  network-reachable device. The remaining work is maintenance: re-run the backfill as new
  checks land.
- **Release engineering.** Semantic-versioned, tagged releases; a published package;
  pinned dependencies.

## Medium-term

- Incremental protocol and vendor identification, prioritized by sector exposure (water and
  wastewater first). The broad parity pass is done; what remains is adding protocols whose wire
  format can be sourced from a public spec or dissector rather than guessed (several are deferred
  for exactly that reason), and deeper per-device vendor/model decode from the traffic already
  recognized.
- Expanding the zero-transmit passive listen mode. The `discover passive` listen mode (bind one's own
  interface, send nothing, and record only what devices announce unsolicited) now covers, beyond ARP,
  RaSTA, and Sparkplug-B, a Tier 1 of strictly zero-transmit self-announcements (LLDP, CDP,
  PROFINET-DCP, GOOSE, Sampled Values, PTP, BACnet I-Am, and BOOTP/DHCP with PXE tagging) and a Tier 2
  reached by a single benign IGMP membership join (OPC UA PubSub, mDNS). A single join is one standard
  packet, not a probe, and no inventory leaves the host. The listeners reuse the validated sniff
  parsers and fail closed without raw-socket capability. What remains is the deferred set whose request
  layout no public source documents — notably Beckhoff ADS 48899 broadcast, held until a real capture
  settles it rather than guessing against a service documented to crash on a malformed datagram.
- Live-hardware validation of probes currently verified only against mocks.
- A check-authoring guide and a growing public test suite, so contributors can add checks
  without weakening the safety and disclosure rules.
- Threat-intelligence correlation, as a consumer rather than a producer. Offline STIX bundle
  ingest, the ATT&CK-for-ICS technique on every check and generated detection, KEV/EPSS correlation,
  per-device threat-intel highlighting (which discovered hosts carry CVE-linked or ATT&CK-technique-
  linked intel), and a TAXII 2.1 poller are in. The poller is a maintainer-side pre-stage adapter: it
  polls on a connected analyst box and stages a STIX bundle the offline tool loads, so the operator
  scan path still sends nothing. That is the same posture the CSAF/EUVD/JVN adapters already use, not
  a relaxation of the offline guarantee. The open remainder is thin: little OT-specific CVE-linked
  content is free over TAXII, so the richest sources stay the ones already consumed (CSAF, KEV, EPSS,
  EUVD, JVN); optional alignment with open OT signature sets is the other step. icsScanner does not run
  a threat-intelligence team and does not produce intelligence or attribution. The ATT&CK-technique
  device join is class-level correlation ("this technique is used against this kind of device"), never
  attribution of a host to an actor. This lane is correlation of open, authoritative sources against
  the inventory and the check corpus, nothing more.

- **Updatable detection content, decoupled from releases.** Landed: the tool resolves its check
  corpus at runtime from a versioned content pack (an installed pack or an environment override,
  falling back to the in-tree corpus), `icsscanner content build/install/update` manages it, and the
  release build attaches the pack to the GitHub Release so `content update` refreshes detections in
  place between engine releases. Packs stay held to the same benign-traffic validation before publish.
- **Scheduled runs.** The command line can schedule recurring zero-transmit discovery
  (`icsscanner schedule`), for a standing passive inventory or a periodic re-scan; schedules run under
  an external cron or systemd timer the tool prints a snippet for, never a daemon or a crontab it edits.
  Only the zero-transmit modes are schedulable today — an unattended run must not emit probes without
  the per-run consent gate, so scheduling active or destructive checks waits until that consent flow is
  designed. A web UI for managing schedules is the remaining piece.
- **Reporting.** The run-to-run comparison (what appeared, changed, or cleared since the last scan, for
  both findings and the device inventory) and the OCSF and PDF outputs have landed. What remains on this
  lane is an executive summary and deeper drill-down, without changing what a finding claims.
- **Automated feed refresh.** Landed: `scripts/update_feeds.py` is the single maintainer-side entry
  point that refreshes the bundled KEV, EPSS, CSAF-index, STIX, and ODVA caches from their
  authoritative sources, with an optional weekly CI job that opens a pull request when the tracked data
  changes. It runs on a connected maintainer box, the same posture as the TAXII poller; the operator
  scan path still sends nothing.

## Longer-term and exploratory

- Behavioral and anomaly detection, built on the existing native matcher and detection-gen rather
  than a separate engine. OT traffic is regular enough (fixed peer sets, periodic polling, stable
  command sets) that deterministic, explainable rules do the work an opaque model would, which is
  what keeps a detection validatable against benign traffic. A first attacker-action signature
  already exists (Triconex TriStation engineering operations). The direction:
  - a passive communication baseline learned from a capture window, flagging unseen
    talker/listener/protocol/command tuples in monitor mode (a new master writing to a read-only
    controller, an engineering command on a process-only segment);
  - protocol-semantic attacker-action detections for events the parsers already decode (controller
    mode changes, program and firmware download, writes to a safety controller), mapped to
    ATT&CK-for-ICS techniques and rendered through detection-gen as behavioral Zeek, Suricata, and
    Sigma-correlation rules;
  - baseline-relative volumetric and cyclic-timing deviation, replacing fixed thresholds with ones
    learned from the same baseline.
  Every such detection is held to the existing bar: validated against benign OT traffic so it does
  not fire on normal engineering activity, and available both in the live passive matcher and as
  portable exported rules. The approach stays deterministic and explainable; a learned statistical
  model is out of scope unless it can meet that same validation bar.
- Deeper passive identity correlation from third-party sensor logs.
- Additional inventory-platform interop beyond Malcolm.
- A server-side capture browser in the web UI, so an operator can pick a pcap already on the host
  rather than type its path or upload it (a browser file input only reads the client side and cannot
  name a server path, and upload copies the whole capture into server memory, which is impractical
  for multi-gigabyte captures). Deferred deliberately: a filesystem-listing endpoint widens the
  local control panel's surface, so it needs a scoped, path-traversal-safe design under an explicit
  capture root, not an open browser. Until then the server-path field and the upload picker cover it.

## Versioning and releases

The project uses semantic versioning. Before 1.0, the CLI and check schema may change
between minor versions. 1.0 marks a stable command-line interface and check format.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Two rules are
non-negotiable for any check contribution: it must be safe by default (no unsolicited
writes or logins), and it must reference a public or vendor-fixed issue.

## Known limitations

What a finding does and does not establish — inventory-grade identification, the narrow
version-suppression scope, passive-capture bounds, out-of-scope CVE classes, and
complements-not-replaces — is documented in [LIMITATIONS.md](LIMITATIONS.md), the canonical
page for the tool's bounds.
