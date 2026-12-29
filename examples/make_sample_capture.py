#!/usr/bin/env python3
"""Generate examples/ics-sample.pcap — a tiny, fully SYNTHETIC capture for the worked example in
EXAMPLES.md. It is authored here (not captured from any real device), so there is no third-party
licence and no real host to scrub. Three frames, chosen to show both ends of what icsScanner
establishes:

  1. Modbus/TCP FC43 MEI "Read Device Identification" response  -> high-confidence vendor/model/fw
  2. EtherNet/IP encapsulation on UDP 44818                     -> low-confidence "endpoint, no identity"
  3. BACnet/IP I-Am broadcast                                   -> high-confidence vendor via Vendor ID

Needs scapy (a dev-only dependency; the scanner itself does not require it to run a scan). Re-run
after changing the worked example:  python3 examples/make_sample_capture.py
"""
from pathlib import Path

try:
    from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap
except ImportError:
    raise SystemExit("scapy is required to regenerate the sample capture: pip install scapy")

OUT = Path(__file__).resolve().parent / "ics-sample.pcap"


def modbus_fc43(src: str, mac: str):
    def obj(oid: int, s: str) -> bytes:
        b = s.encode()
        return bytes([oid, len(b)]) + b
    objs = obj(0x00, "Schneider Electric") + obj(0x01, "BMX P34 2020") + obj(0x02, "V2.70")
    pdu = bytes([0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x03]) + objs      # [6] = object count = 3
    length = len(pdu) + 1                                                # +1 for the unit id
    mbap = bytes([0x00, 0x01, 0x00, 0x00, length >> 8, length & 0xFF, 0x00])
    return Ether(src=mac) / IP(src=src, dst="10.0.0.5") / TCP(sport=502, dport=50001, flags="PA") / Raw(mbap + pdu)


def enip(src: str, mac: str):
    hdr = bytes.fromhex("6300" + "0000" + "00000000" + "00000000" + "0000000000000000" + "00000000")
    return Ether(src=mac) / IP(src=src, dst="10.0.0.5") / UDP(sport=44818, dport=50002) / Raw(hdr)


def bacnet_iam(src: str, mac: str, vendor_id: int = 10, instance: int = 1001):
    objid = ((8 << 22) | instance).to_bytes(4, "big")                   # object type 8 = device
    apdu = (bytes([0x10, 0x00, 0xC4]) + objid                           # I-Am + Object Identifier
            + bytes([0x22, 0x01, 0xC0])                                 # Max-APDU-Length (UINT)
            + bytes([0x91, 0x00])                                       # Segmentation (ENUMERATED)
            + bytes([0x21, vendor_id]))                                 # Vendor Id (UINT, 1 byte)
    npdu = bytes([0x01, 0x00])
    bvlc = bytes([0x81, 0x0B, 0x00, 4 + len(npdu) + len(apdu)])         # Original-Broadcast-NPDU
    return Ether(src=mac) / IP(src=src, dst="10.0.0.255") / UDP(sport=47808, dport=47808) / Raw(bvlc + npdu + apdu)


def main() -> None:
    # synthetic source MACs (realistic OUIs: Schneider 00:80:f4, Rockwell 00:00:bc, Honeywell 00:40:11)
    pkts = [modbus_fc43("10.0.0.11", "00:80:f4:11:22:33"),
            enip("10.0.0.12", "00:00:bc:44:55:66"),
            bacnet_iam("10.0.0.13", "00:40:11:77:88:99")]
    wrpcap(str(OUT), pkts)
    print(f"wrote {OUT} ({len(pkts)} frames)")


if __name__ == "__main__":
    main()
