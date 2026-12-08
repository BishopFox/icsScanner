# PROFINET DCP packet analyzer (Spicy)

PROFINET DCP (Discovery and Configuration Protocol) rides directly on Ethernet as EtherType 0x8892
with no IP layer. That puts it out of reach of Suricata rules and Zeek's connection-based analyzers,
which both operate at IP/L4 and above — so the byte-pattern detection formats (Suricata, Zeek
signatures) can't express it, and detection-gen's Suricata/Zeek-signature renderers deliberately
emit nothing for a check with `transport: ethernet`.

This Spicy grammar is the faithful detector. It registers as a Zeek **packet** analyzer under
EtherType 0x8892, parses the DCP Get/Set PDU, and raises `profinet_dcp::message` with the parsed
service fields. The generated NOTICE policy (detection-gen's `zeek-protocol` renderer, driven by the
check's `detection_hints.protocol_event` block) hooks that event and alerts on an unauthenticated
Set Request.

## Files

- `profinet_dcp.spicy` — the grammar (FrameID + Get/Set PDU; non-DCP FrameIDs are left unparsed so
  high-rate cyclic RT frames on the same EtherType raise no event).
- `profinet_dcp.evt` — Zeek/Spicy binding: declares the packet analyzer and the event.

## Build and use

```sh
# Build the loadable analyzer object (needs zeek-spicy / spicyz on PATH):
spicyz -o profinet_dcp.hlto profinet_dcp.spicy profinet_dcp.evt

# Run Zeek with the analyzer and the generated detection policy:
zeek -r traffic.pcap profinet_dcp.hlto <check_id>.protocol.zeek
```

`build.sh` runs the `spicyz` step. The `.hlto` is a build artifact (platform-specific) and is
gitignored; build it where you deploy.

## Validation

Validated on Zeek 9.0.2 (2026-12-08): a crafted DCP `Set(Control/Signal)` Request frame
(service_id=4, service_type=0, option=0x05/Control, suboption=0x03/Signal — the exact bytes
`core/fingerprint.py::_dcp_set_signal_request()` emits) raised the generated NOTICE, and a cyclic
PROFINET RT frame (FrameID 0x8000) on the same EtherType raised nothing.
