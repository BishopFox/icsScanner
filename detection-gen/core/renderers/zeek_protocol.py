"""Field-level Zeek protocol-event policy renderer (the detection-gen standout, deepened).

The `zeek` (signature) and `zeek-policy` (NOTICE) renderers match the raw payload. This one emits a
TRUE field-level detection: it hooks a Zeek protocol-analyzer event and tests a parsed field, e.g.
"Modbus function_code == 6 (write single register)" or "DNP3 fc == 18 (COLD_RESTART)". It is driven by
a structured `detection_hints.protocol_event` block (which Zeek event + a condition expression), so —
unlike a byte signature — it reasons about the dissected protocol, not bytes on the wire.

Scope: Modbus and DNP3 use Zeek's BUILT-IN analyzers, so these policies load and run on stock Zeek
(validated against Zeek 9.0.1) with no extra parsers. The ICSNPP analyzers (ENIP/CIP, BACnet, etc.)
raise their own events with their own signatures; extending `_EVENT_SIGS` to those requires an
ICSNPP-equipped Zeek to validate against, so they are intentionally not emitted here yet.

`detection_hints.protocol_event`:
    zeek_event: modbus_message            # one of _EVENT_SIGS below
    condition:  "is_orig && headers$function_code == 6"   # a Zeek boolean expr over the event's args
    description: "..."                    # optional
The condition is authored against the event's arguments (documented per event below). The renderer
supplies the correct handler signature, the required @load, the Notice::Type, and the NOTICE.
"""
from __future__ import annotations

import re
from typing import Optional

from core.check_loader import CheckRecord

# zeek_event -> (handler signature, @load needed, a hint of the fields available to `condition`)
_EVENT_SIGS = {
    # modbus_message(c, headers: ModbusHeaders, is_orig). headers$ fields: tid, pid, uid, function_code, len.
    "modbus_message": ("(c: connection, headers: ModbusHeaders, is_orig: bool)", "base/protocols/modbus"),
    # dnp3_application_request_header(c, is_orig, application, fc). fc = DNP3 function code.
    "dnp3_application_request_header": ("(c: connection, is_orig: bool, application: count, fc: count)", "base/protocols/dnp3"),
    "dnp3_application_response_header": ("(c: connection, is_orig: bool, application: count, fc: count, iin: count)", "base/protocols/dnp3"),
}


def _base(check_id: str) -> str:
    return re.sub(r"[^0-9a-zA-Z]+", "_", check_id).strip("_")


def _render_cert_fingerprint(record: CheckRecord) -> Optional[str]:
    """A Zeek policy matching a baked/shared server certificate by SHA-256, from
    detection_hints.cert_fingerprint. Hooks the stock `x509_certificate` event and compares the
    SHA-256 of the presented certificate (sha256_hash over x509_get_certificate_string) against the
    known baked value — the exact match stock Suricata cannot express. Issuer DN is matched as a
    secondary signal in the companion Suricata rule.

    Loads cleanly on Zeek 9.0.2 (the x509_certificate hook, the two BiFs and `f$conns` are stock
    API). The SHA-256 comparison itself is NOT exercised here against a live certificate — that would
    need a TLS pcap presenting the baked cert — so review the match on a sensor before relying on it."""
    cf = record.detection_hints.get("cert_fingerprint")
    if not isinstance(cf, dict):
        return None
    sha = (cf.get("cert_sha256") or "").strip().lower()
    if not sha:
        return None  # the whole point of the Zeek path is the exact SHA-256 match
    base = _base(record.check_id)
    note_type = f"ICS_cert_{base}"
    msg = f"ICS-SCANNER CERT - {record.check_id}".replace('"', "'")
    mitre = record.detection_hints.get("mitre_attack_id") or ""
    sub = f"tls/{mitre}" if mitre else "tls"
    issuer = cf.get("issuer") or ""

    meta = ["# detection_gen_mode: cert_fingerprint", f"# check_id: {record.check_id}"]
    if issuer:
        meta.append(f"# cert_issuer: {issuer}")
    if record.cve_id:
        meta.append(f"# cve: {record.cve_id}")
    if mitre:
        meta.append(f"# mitre_attack_id: {mitre}")

    return (
        f"# Auto-generated Zeek x509 policy by detection-gen from icsScanner check '{record.check_id}'.\n"
        f"# Raises a NOTICE when a TLS endpoint presents the shared/baked certificate whose SHA-256 is\n"
        f"# {sha}.\n"
        f"# Loads on Zeek 9.0.2; the SHA-256 match is not exercised against a live cert here — review\n"
        f"# on a sensor before relying on it (see renderer docstring).\n"
        + "\n".join(meta) + "\n"
        f"@load base/protocols/ssl\n"
        f"@load base/frameworks/notice\n\n"
        f"module ICS_Scanner;\n\n"
        f"export {{\n\tredef enum Notice::Type += {{ {note_type} }};\n}}\n\n"
        f"event x509_certificate(f: fa_file, cert_ref: opaque of x509, cert: X509::Certificate)\n"
        f"\t{{\n"
        f'\tif ( to_lower(sha256_hash(x509_get_certificate_string(cert_ref))) != "{sha}" )\n'
        f"\t\treturn;\n"
        f"\tfor ( cid, c in f$conns )\n"
        f"\t\tNOTICE([$note=ICS_Scanner::{note_type},\n"
        f'\t\t        $msg="{msg}",\n'
        f'\t\t        $sub="{sub}",\n'
        f"\t\t        $conn=c]);\n"
        f"\t}}\n"
    )


def _render_packet_analyzer(record: CheckRecord, pe: dict) -> Optional[str]:
    """A NOTICE policy driven by a Spicy PACKET analyzer, for a raw-L2 (non-IP) protocol that Zeek's
    connection-based analyzers and Suricata rules can't see — e.g. PROFINET DCP (EtherType 0x8892).

    The packet analyzer itself lives under detection-gen/analyzers/<source>/ and must be built with
    spicyz and installed into Zeek; this policy registers the EtherType->analyzer mapping and hooks
    the analyzer's event, testing PARSED fields (service_id/service_type/option) rather than bytes.
    Validated against Zeek 9.0.2 with the profinet-dcp analyzer loaded (a crafted DCP Set-Request
    frame raised the NOTICE; a cyclic RT frame on the same EtherType did not)."""
    pa = pe.get("packet_analyzer")
    ev = pe.get("zeek_event")
    params = (pe.get("event_params") or "").strip()
    cond = (pe.get("condition") or "").strip()
    if not isinstance(pa, dict) or not ev or not params or not cond:
        return None
    name = (pa.get("name") or "").strip()
    ethertype = pa.get("ethertype")
    source = (pa.get("source") or "").strip()
    if not name or ethertype is None:
        return None
    ethertype = int(ethertype)

    hints = record.detection_hints
    app = hints.get("app_protocol") or "ics"
    mitre = hints.get("mitre_attack_id") or ""
    sub = f"{app}/{mitre}" if mitre else app
    base = _base(record.check_id)
    note_type = f"ICS_proto_{base}"
    msg = f"ICS-SCANNER PROTOCOL - {record.check_id}".replace('"', "'")

    meta = ["# detection_gen_mode: protocol_event (packet-analyzer, raw L2)",
            f"# check_id: {record.check_id}", f"# zeek_event: {ev}"]
    if record.cve_id:
        meta.append(f"# cve: {record.cve_id}")
    if mitre:
        meta.append(f"# mitre_attack_id: {mitre}")
    desc = pe.get("description") or record.description
    desc_comment = "\n".join(f"# {line}" for line in str(desc).split("\n"))
    src_hint = f" (source: detection-gen/analyzers/{source}/)" if source else ""

    return (
        f"# Auto-generated Zeek packet-analyzer policy by detection-gen from icsScanner check "
        f"'{record.check_id}'.\n"
        f"# {app.upper()} rides directly on Ethernet (EtherType {ethertype:#06x}) with no IP, so it is\n"
        f"# invisible to Suricata rules and Zeek's connection analyzers. This hooks a Spicy PACKET\n"
        f"# analyzer and tests a PARSED field, not a byte pattern.\n"
        f"# REQUIRES the Spicy analyzer '{name}'{src_hint} built with spicyz and installed into Zeek;\n"
        f"# this policy only registers the EtherType mapping and raises the NOTICE.\n"
        f"{desc_comment}\n"
        + "\n".join(meta) + "\n"
        f"@load base/frameworks/notice\n\n"
        f"module ICS_Scanner;\n\n"
        f"export {{\n\tredef enum Notice::Type += {{ {note_type} }};\n}}\n\n"
        f"event zeek_init()\n"
        f"\t{{\n"
        f"\tPacketAnalyzer::register_packet_analyzer(PacketAnalyzer::ANALYZER_ETHERNET, {ethertype:#06x},\n"
        # Zeek names a Spicy packet analyzer's tag ANALYZER_SPICY_<UPPERCASE of the .evt analyzer
        # name> — so uppercase the YAML name to match regardless of its casing. The .evt analyzer
        # name must still SPELL the same (e.g. .evt `spicy::ProfinetDCP` <-> YAML name PROFINETDCP);
        # smoke_test_generate.py cross-checks that against the real analyzers/<source>/*.evt.
        f"\t                                         PacketAnalyzer::ANALYZER_SPICY_{name.upper()});\n"
        f"\t}}\n\n"
        f"event {ev}({params})\n"
        f"\t{{\n"
        f"\tif ( {cond} )\n"
        f"\t\tNOTICE([$note=ICS_Scanner::{note_type},\n"
        f'\t\t        $msg="{msg}",\n'
        f'\t\t        $sub="{sub}"]);\n'
        f"\t}}\n"
    )


def render(record: CheckRecord, mode: str) -> Optional[str]:
    # protocol_event / cert_fingerprint are mode-independent; emit once (key to "narrow").
    if mode != "narrow" or not record.has_hints:
        return None
    pe = record.detection_hints.get("protocol_event")
    if not isinstance(pe, dict):
        return _render_cert_fingerprint(record)
    if isinstance(pe.get("packet_analyzer"), dict):
        return _render_packet_analyzer(record, pe)
    ev = pe.get("zeek_event")
    cond = (pe.get("condition") or "").strip()
    if not ev or not cond or ev not in _EVENT_SIGS:
        return None
    sig, load = _EVENT_SIGS[ev]

    hints = record.detection_hints
    app = hints.get("app_protocol") or "ics"
    mitre = hints.get("mitre_attack_id") or ""
    sub = f"{app}/{mitre}" if mitre else app
    base = _base(record.check_id)
    note_type = f"ICS_proto_{base}"
    msg = f"ICS-SCANNER PROTOCOL - {record.check_id}".replace('"', "'")

    meta = ["# detection_gen_mode: protocol_event", f"# check_id: {record.check_id}",
            f"# zeek_event: {ev}"]
    if record.cve_id:
        meta.append(f"# cve: {record.cve_id}")
    if mitre:
        meta.append(f"# mitre_attack_id: {mitre}")
    desc = pe.get("description") or record.description
    desc_comment = "\n".join(f"# {line}" for line in str(desc).split("\n"))

    return (
        f"# Auto-generated field-level Zeek policy by detection-gen from icsScanner check "
        f"'{record.check_id}'.\n"
        f"# Hooks the protocol-analyzer event and tests a PARSED field (not a byte pattern).\n"
        f"{desc_comment}\n"
        + "\n".join(meta) + "\n"
        f"@load {load}\n"
        f"@load base/frameworks/notice\n\n"
        f"module ICS_Scanner;\n\n"
        f"export {{\n\tredef enum Notice::Type += {{ {note_type} }};\n}}\n\n"
        f"event {ev}{sig}\n"
        f"\t{{\n"
        f"\tif ( {cond} )\n"
        f"\t\tNOTICE([$note=ICS_Scanner::{note_type},\n"
        f'\t\t        $msg="{msg}",\n'
        f'\t\t        $sub="{sub}",\n'
        f"\t\t        $conn=c]);\n"
        f"\t}}\n"
    )


def output_filename(record: CheckRecord, mode: str) -> str:
    hints = record.detection_hints or {}
    if not isinstance(hints.get("protocol_event"), dict) and isinstance(hints.get("cert_fingerprint"), dict):
        return f"{record.check_id}.cert.zeek"
    return f"{record.check_id}.protocol.zeek"
