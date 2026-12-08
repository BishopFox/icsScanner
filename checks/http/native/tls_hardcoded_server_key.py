"""Generic native check — detect a device presenting a KNOWN HARDCODED TLS server certificate /
public key. Reusable across vendors: the known fingerprints come from CheckMetadata.params, so a new
product shipping an identical-across-all-units TLS cert/key (extractable from firmware) is a new
`checks/` YAML, not new Python. Built 2026-10-07 to cover the hardcoded-TLS-key candidate group
(e.g. the Avocent AutoView / IPUHD hardcoded-SSL-key findings) — a recurring ICS/IT-OT vuln class
(shared private key -> passive decryption / MITM of every unit's TLS).

BENIGN: a single TLS handshake and a READ of the server's certificate — no credentials are sent, no
request beyond the handshake is made. Verification is cert-read only.

Detection: connect TLS (cert verification disabled — we are fingerprinting, not trusting), read the
presented certificate (DER), and compare two stable identifiers against the configured known list:
  - cert_sha256 : SHA-256 over the whole DER certificate (exact-cert match).
  - spki_sha256 : SHA-256 over the certificate's SubjectPublicKeyInfo (the stable key identifier —
                  matches even if the device regenerates the cert around the same hardcoded key,
                  which is the actual compromise).
CONFIRMED on the first match; NOT_APPLICABLE if a cert is retrievable but matches nothing known;
NOT_APPLICABLE (not ERROR) if no TLS cert can be retrieved (port closed / not TLS).

params schema:
  known_keys:   list of {label, cert_sha256?, spki_sha256?} — hex (colons optional); at least one hash per entry.
  default_port: fallback TLS port if the target doesn't specify one (default 443).
  timeout:      TLS connect/handshake timeout in seconds (default 5.0).
  sni:          optional SNI server_name to send (default: the target host).
"""
from __future__ import annotations

import hashlib
import socket
import ssl
from typing import Optional

from core.check import Check, CheckResult, CheckStatus
from core.target import Target

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
except Exception:  # cryptography is present in this environment; degrade to cert_sha256-only if not
    x509 = None


def _fetch_peer_cert_der(host: str, port: int, timeout: float, sni: Optional[str]) -> bytes:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=(sni or host)) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise OSError("no peer certificate")
    return der


def _norm(h: Optional[str]) -> str:
    return (h or "").lower().replace(":", "").replace(" ", "").strip()


class TlsHardcodedServerKeyCheck(Check):
    def probe(self, target: Target, rate_limiter=None) -> CheckResult:
        params = self.metadata.params or {}
        known = params.get("known_keys", [])
        port = target.port or params.get("default_port", 443)
        timeout = params.get("timeout", 5.0)
        sni = params.get("sni")

        if not known:
            return self._result(target, CheckStatus.ERROR, "check has no known_keys configured in params")

        if rate_limiter is not None:
            rate_limiter.acquire(target.host)
        try:
            der = _fetch_peer_cert_der(target.host, port, timeout, sni)
        except OSError:
            return self._result(target, CheckStatus.NOT_APPLICABLE,
                                f"no TLS certificate retrievable on {target.host}:{port}")

        cert_sha = hashlib.sha256(der).hexdigest()
        spki_sha = None
        if x509 is not None:
            try:
                cert = x509.load_der_x509_certificate(der)
                spki = cert.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                spki_sha = hashlib.sha256(spki).hexdigest()
            except Exception:
                spki_sha = None

        for entry in known:
            label = entry.get("label", "")
            if _norm(entry.get("cert_sha256")) and _norm(entry.get("cert_sha256")) == cert_sha:
                return self._result(target, CheckStatus.CONFIRMED,
                                    f"device presents a KNOWN hardcoded TLS certificate ({label}) — "
                                    f"cert SHA-256 match ({cert_sha}); the private key is shared across "
                                    f"all units and extractable from firmware (passive decryption / MITM)")
            if _norm(entry.get("spki_sha256")) and spki_sha and _norm(entry.get("spki_sha256")) == spki_sha:
                return self._result(target, CheckStatus.CONFIRMED,
                                    f"device presents a KNOWN hardcoded TLS public key ({label}) — "
                                    f"SubjectPublicKeyInfo SHA-256 match ({spki_sha}); the matching "
                                    f"private key is shared across all units (passive decryption / MITM)")

        return self._result(target, CheckStatus.NOT_APPLICABLE,
                            f"TLS cert present but no known-hardcoded match "
                            f"(cert-sha256 {cert_sha[:16]}…, spki-sha256 {(spki_sha or 'n/a')[:16]}…)")

    def _result(self, target: Target, status: CheckStatus, description: str = "") -> CheckResult:
        return CheckResult(
            check_id=self.metadata.check_id,
            protocol=self.metadata.protocol,
            target=str(target),
            status=status,
            confidence=self.metadata.confidence,
            cve_id=self.metadata.cve_id,
            can_id=self.metadata.can_id,
            severity=self.metadata.severity,
            description=description,
        )


CHECK_CLASS = TlsHardcodedServerKeyCheck
