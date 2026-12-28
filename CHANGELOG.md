# Changelog

All notable changes to icsScanner are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses semantic versioning.

## [Unreleased]

## [0.5.0] — 2026-12-28

### Added
- Per-device threat-intel highlighting in reports (text + HTML): a "Threat intel by device" section
  that rolls each finding's threat-intel context up by target host, in two clearly labeled classes —
  CVE-linked (actors/campaigns/malware a STIX bundle ties to a device's CVE) and technique-level (who
  is known to use an ATT&CK-for-ICS technique the device's findings map to). The technique join is a
  class-level correlation signal ("this technique is used against this kind of device"), kept out of
  the priority sort and explicitly labeled not attribution. No-op unless an offline STIX bundle is
  loaded.
- Maintainer-side TAXII 2.1 poller (`core/taxii_feed.py`, `scripts/poll_taxii.py`): polls a TAXII
  collection on a connected analyst box and stages a STIX 2.1 bundle the offline tool loads via
  `ICSSCANNER_STIX_BUNDLE` — the operator scan path gains no network client, so the zero-transmit
  posture is unchanged (same model as the CSAF/EUVD/JVN adapters). Hand-rolled on urllib with
  `more`/`next` pagination, the TAXII 2.1 media type, optional bearer/basic auth read only from the
  environment, and an `added_after` delta checkpoint. The staged bundle is scope-filtered to the
  object types the consumer uses (indicator/sighting/pattern dropped — stays consumer-not-producer).
  Ships a free launch feed (`--feed mitre-attack-ics`, MITRE's public ATT&CK TAXII ICS collection),
  with private/paid collections (CISA AIS, vendor OT intel) as later drop-ins behind the same adapter.
- EIP and RedEye CVE feeds wired into the TAXII poller, and CVE-linked actor/campaign/malware context
  now shown per device in the discovery CLI. These are general IT CVE intel sources, not OT-specific.
- Passive communication baseline (`core/comm_baseline.py`): a learn run records each asset's peers,
  services, active hours, and packet rate from a capture window; a monitor run flags new-talker,
  new-service, off-hours, and volumetric deviations, plus never-seen control commands (carrying the
  matched check's ATT&CK id). Deterministic and explainable, no learned statistical model. Needs
  `--detections` on both runs for the command-level signal; a detection-less baseline tracks no
  commands and raises no false new-command flag.
- Protocol-semantic attacker-action detections: seven detection-only checks across Modbus/TCP,
  S7comm, DNP3, and IEC 60870-5-104 (unauthenticated writes, diagnostic restart / force-listen-only,
  S7 write-var and PLC stop, block download, DNP3 analog-output command, IEC104 reset-process), each
  ATT&CK-mapped and exported through detection-gen. Byte patterns come only from public specs and the
  Wireshark dissector, with the derivation recorded in each check header.
- Report exports to OCSF 1.3.0 and SARIF 2.1.0. Vulnerability findings export as OCSF Vulnerability
  Finding (class 2002) and SARIF results with an ATT&CK-for-ICS taxonomy and STIX result properties;
  observed activity from a pcap or live capture exports as OCSF Detection Finding (class 2004) and
  SARIF warning/note results, labeled "observed activity, not confirmed compromise". CSV gained STIX
  context columns. Wired into the CLI, scan policy, and web download menu.
- PDF report output for both the findings report and the discovery report (WeasyPrint, falling back
  to headless Chromium or wkhtmltopdf), with a print stylesheet tuned for A4.
- Tier 1 zero-transmit IP-layer passive listeners for `discover passive`: BACnet I-Am (UDP 47808) and
  BOOTP/DHCP (UDP 67/68), on a shared receive-only AF_PACKET loop that fails closed without
  CAP_NET_RAW. The DHCP fingerprint (RFC 2131/2132) also flags PXE network boot (RFC 4578) as a
  secondary asset-class hint, not a vulnerability; the same decoder runs on uploaded pcaps.
- New device identity decode from already-recognized traffic: HART-IP names the vendor from the
  Cmd0 manufacturer id, PROFINET-DCP resolves vendor ids (names Xinje 0x02CC), and a CODESYS v2
  runtime identify probe (TCP 1200/2455). New web/identity fingerprints for Hitachi HX-RIO3, Bender
  PEM735, and the AutomationDirect STRIDE SGW.

- Run-to-run diff: `icsscanner diff [old] [new]` compares two saved runs and reports what appeared,
  cleared, or changed since the last one. Works on check-finding runs (keyed by check and target) and,
  with `--discovery`, on device-inventory runs (keyed by IP/MAC, tracking vendor/model/firmware and the
  matched-CVE set). With the run paths omitted it auto-selects the two newest matching runs in
  `--output`; `--json` writes the diff as machine-readable JSON. Reads local runs only, transmits
  nothing.
- `scripts/update_feeds.py`: one maintainer-side entry point that refreshes the bundled correlation
  data (CISA KEV + FIRST EPSS, ODVA/CIP vendor ids, the CISA CSAF OT advisory index, and the MITRE
  ATT&CK ICS STIX bundle) by orchestrating the existing per-source refreshers. Best-effort with a
  per-feed summary and a non-zero exit if any feed failed. An optional weekly GitHub Actions workflow
  (`update-feeds.yml`) runs the two tracked-data feeds and opens a pull request when they change. The
  offline scan path still imports no network client.
- Detection content as a versioned pack, decoupled from the source tree: `icsscanner content`
  (`status` / `build` / `install` / `update`) with a pack builder (`scripts/build_content_pack.py`,
  checks corpus + optional generated rule packs + a manifest). The scan path and web server resolve
  the checks directory at runtime (`$ICSSCANNER_CONTENT_DIR` override, then an installed pack under
  the per-user content home, then the in-tree `checks/` as the unchanged default). `content update`
  downloads the latest pack from the project's GitHub Releases (public read-only HTTP, generic
  User-Agent); the release workflow attaches the pack as an asset. Extraction rejects path-traversal
  members, and a pack carries YAML and rule text only, never code.
- Scan scheduling for recurring passive/discovery runs: `icsscanner schedule`
  (`add` / `list` / `remove` / `run-due` / `cron`) over a JSON schedule store. Only the zero-transmit
  discover modes (`passive`, `sniff`) are schedulable; active discovery and active/destructive scans
  are refused, because an unattended run must not emit probes without the per-run consent gate. It is
  driven by an external cron or systemd timer that the tool emits a snippet for (`schedule cron`); it
  never edits crontab or runs a daemon of its own.

### Changed
- Web server caches the check registry per process instead of reloading it on every request.
- Web Credits: removed the duplicative footer "Credits & CVEs" link; the expandable Credits card is
  the single canonical place and is unchanged.

### Fixed
- `discover passive` on a pcap raises a clear error for a missing or unreadable capture path instead
  of silently finding nothing.
- TAXII discovery falls back to the configured base URL when a server's discovery endpoint returns
  503, so a transient outage does not abort a maintainer-side poll.

## [0.4.0] — 2026-12-24

### Added
- Active WS-Discovery and SSDP/UPnP discovery (`discover active --method wsdiscovery` / `--method ssdp`):
  WS-Discovery sends the two standard match-all Probe envelopes (OASIS 2009 for ONVIF IP cameras,
  Microsoft 2005/04 for Windows hosts and network printers) to 239.255.255.250:3702 and collects the
  ProbeMatch (service URL, endpoint uuid, ONVIF model/name/location scopes); SSDP sends one M-SEARCH to
  239.255.255.250:1900 and collects the device type, USN, LOCATION and SERVER. Both are multicast,
  read-only, TTL 1 (segment-local), take no CIDR, and parse the untrusted responses with bounded regex
  extraction rather than an XML parser (no entity-expansion surface). The request formats and header/
  element sets are verified against the OASIS WS-Discovery 1.1 spec, Microsoft's WSDAPI reference, and
  the UPnP Device Architecture; no vendor is inferred from the freeform SERVER/scope banners. End-to-end
  loopback tests.
- Active Moxa device discovery (`discover active --method moxa`): one UDP/4800 device-search broadcast,
  identifying every responding Moxa NPort / MGate / switch by its OUI and MAC. The request and reply
  gate are verified against Metasploit's moxa_discover module; model/IP/name are not decoded (no primary
  source documents those offsets). Same /20 cap and single-packet posture as the other broadcast sweeps.
- One-IGMP-join multicast passive listeners for OPC UA PubSub (`opcua_pubsub`, needs `--pubsub-group`,
  since PubSub has no spec-fixed group) and mDNS/DNS-SD (`mdns`, 224.0.0.251:5353), in `discover passive`.
  Each performs a single IGMP membership join and then only receives, reusing the UADP and mDNS response
  parsers the pcap path already uses. No application packet is sent.
- Active BACnet/IP Who-Is broadcast discovery (`discover active --method bacnet`): one UDP/47808
  Who-Is to the segment broadcast, collecting I-Am responses into one device per responder (device
  instance + vendor). Reuses the verified Who-Is request and I-Am decoder the unicast probe already
  uses, so no new wire format; same /20 safety cap and single-packet posture as the EtherNet/IP and
  CODESYS broadcast sweeps. End-to-end loopback test.
- Tier 1 zero-transmit live passive listeners for six L2 self-announcing protocols — LLDP, CDP,
  PROFINET-DCP, GOOSE, Sampled Values, and PTP — wired into `discover passive` (`--protocols
  lldp,cdp,...`). Each is a pure receive loop that sends nothing, reusing the validated frame parsers
  the pcap-ingest path already uses, and fails closed without CAP_NET_RAW, same posture as the ARP
  listener. Recovers switch/device topology (LLDP/CDP), station and vendor identity (PROFINET-DCP),
  publisher IED identity (GOOSE/SV), and grandmaster clock identity (PTP) for zero packets on the wire.
- Passive parsers for two self-announcing protocols: PTP/IEEE 1588 (L2 EtherType 0x88F7 and UDP
  319/320), which recovers grandmaster identity, clockClass, priority, and timeSource from Announce
  messages — the timing fingerprint of a substation or industrial time master; and broker-less OPC UA
  PubSub (UADP NetworkMessage over UDP), which recovers publisher id and writer-group / dataset-writer
  ids, distinct from the OPC UA client/server probe on TCP 4840. Both fail closed on a short or
  inconsistent header and are unit-tested against synthesized frames.
- SARIF 2.1.0 report export (`--report-sarif` on scan, `--sarif` on discover) and a SARIF download in
  the web UI alongside HTML and CSV.
- ATT&CK-for-ICS technique id on every finding (text/CSV/JSON/HTML) and on generated Sigma rules.
- OT-context exposure in finding prioritization: a confirmed finding on a reachable service ranks above
  a fingerprint-only one, as a tiebreak under KEV/EPSS/CVSS, never overriding it.
- Offline STIX 2.1 bundle ingest (file-based, no TAXII) that tags a correlated CVE with public advisory
  and campaign context. Default-off; no network connection, no inventory egress.
- Cancellable long-running passive captures in the web UI, keeping the partial inventory.

### Fixed
- Copy-hosts from a passive run no longer emits blank entries for MAC-only L2 sightings that have no IP.

## [0.3.0] — 2026-11-17

First packaged release: a `pyproject.toml` with an `icsscanner` entry point and single-sourced version.

### Operating modes
- **Active scan** — safety-first checks against an explicit target inventory (default fingerprint-only;
  destructive checks are opt-in behind a consent gate). CLI, reusable policy files, and a localhost web UI.
- **Passive discovery (zero-transmit)** — `discover sniff` reads a SPAN/mirror port, TAP, pcap, or an
  existing Zeek/ICSNPP sensor's logs and never transmits, producing an asset inventory + CVE correlation,
  and (with `--detections`) an Observed-Activity section from the check corpus' own signatures.
- **Malcolm interop** — read a running Malcolm's asset inventory via `mapi` and push correlated CVE
  findings back into its dashboards (both directions), against an operator's own Malcolm.

### Discovery / protocol coverage
- Native passive parsers across many ICS protocols, several validated against real captures (including a
  Mitsubishi MELSOFT parser confirmed on a live GX Works capture, SLMP 3E/4E with MELSEC CPU-model
  extraction, Crestron UDP device-info, and IEC-61850 GOOSE/SV).
- Raw-IP and Linux-cooked pcap link types (mobile/VPN captures), and TLS handshake metadata with
  multi-segment certificate reassembly.

### Vulnerability correlation
- Version-range gating (`core/version_match.py`): a finding is suppressed only when a device's firmware is
  *known* to be outside the advisory's affected range. The comparator fails safe on non-semver ICS firmware
  strings (service-pack/build suffixes), never suppressing a real finding on an uncertain comparison.
- `scripts/backfill_versions.py` proposes version specs from NVD as a reviewed manifest (clean-semver,
  non-credential rows only), rather than a blind auto-edit.

### Detection content
- `detection-gen/` renders the check corpus' signatures as deployable Sigma / Splunk-ESCU / Suricata / Zeek
  rules, validated against labeled ICS pcaps.

### Reporting
- JSONL + text summary, plus HTML / CSV / SVG reports for both scan findings and the discovery inventory.

### Packaging
- `pip install -e .` (or `pip install .`) provides the `icsscanner` command; protocol-specific libraries
  install via the `full` extra. The check corpus, feed data, and web assets are bundled via package-data +
  `MANIFEST.in`, so a non-editable install is self-contained.
