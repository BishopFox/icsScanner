"""Native check — Lantronix device-server identity fingerprint via LDP ("77FEh"), UDP 30718.

Lantronix serial device servers answer a proprietary discovery protocol on UDP 30718 (0x77FE),
documented as the "query port" in Lantronix's own user guides (EDS3000 PMD-00010, EDS5000
PMD-00226) — the port DeviceInstaller / Lantronix Provisioning Manager use for auto-discovery. A
device that answers the LDP INF query with a well-formed 0x000000F7 reply IS a Lantronix device
server, so "it answered this query" and "it is identified" are the same fact. This check therefore
reuses core.fingerprint.probe_lantronix_identity() directly (see that function's docstring for the
full sourcing note: the wire format is kost's public lantronix77feh.lua NSE library, read this pass,
not reverse-engineered or recalled) rather than duplicating the probe.

FINGERPRINT_ONLY, read-only, benign: the reused probe sends only the INF query (0x000000F6), which
returns device type + MAC. It never sends the SETUP/0xF8 query (which would pull the device's stored
"simple password" off the wire) and never any set/reset command. No credential is submitted. This
identifies the device for inventory and CVE correlation — it does not test any of the Lantronix CVEs
(ICSA-26-069-02 / -272-01 / -351-05), which are post-authentication or otherwise exploit-requiring
and tracked as candidate records, not armed here.

No CVE — asset identification, not a vulnerability. disclosure_status: public (the LDP query port is
Lantronix's own documented discovery mechanism).
"""

from __future__ import annotations

from core.check import Check, CheckResult, CheckStatus
from core.fingerprint import probe_lantronix_identity
from core.target import Target

_DEFAULT_PORT = 30718
_TIMEOUT_S = 5.0


class LantronixLdpIdentityCheck(Check):
    def probe(self, target: Target, rate_limiter=None) -> CheckResult:
        port = target.port or _DEFAULT_PORT

        if rate_limiter is not None:
            rate_limiter.acquire(target.host)

        result = probe_lantronix_identity(target.host, port=port, timeout=_TIMEOUT_S)

        if result.confidence != "high":
            return self._result(
                target, CheckStatus.NOT_APPLICABLE,
                description=f"no Lantronix LDP response from {target.host}:{port} ({result.method})",
            )

        devtype = result.extra.get("devtype", "?")
        mac = result.extra.get("mac", "?")
        oui = result.extra.get("oui_vendor", "unknown")
        return self._result(
            target, CheckStatus.CONFIRMED,
            description=(
                f"{target.host}:{port} answered the Lantronix LDP (77FEh) discovery query — a "
                f"Lantronix device server (EDS/G520/X300/XPort family). device-type 0x{devtype}, "
                f"MAC {mac} (OUI: {oui}). Identity only (FINGERPRINT_ONLY); no credential submitted, "
                f"no vulnerability tested"
            ),
        )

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


CHECK_CLASS = LantronixLdpIdentityCheck
