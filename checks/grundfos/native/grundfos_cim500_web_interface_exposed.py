"""Native check -- Grundfos CIM 500 Ethernet comms-module web interface exposed. SAFE + READ-ONLY.

The Grundfos CIM 500 is the Ethernet Communication Interface Module that bridges Grundfos pumps and
controllers onto Modbus TCP, BACnet/IP, PROFINET IO, EtherNet/IP and GENIpro TCP. It runs an eCos RTOS
with a Softing Industrial Automation protocol stack and serves an HTTPS management web UI (it redirects
:80 -> HTTPS). Grounded in firmware triaged 2026-12-08: V05.09.00, V06.18.07, V08.10.00 and V10.01.00
"MKII". A network-reachable management interface is the exposed-ICS-web-management surface CISA Water
and Wastewater Sector guidance says to keep off untrusted networks -- the CIM 500 is the remote-config
entry point and the protocol bridge onto the pump control network.

This reuses core.fingerprint.probe_grundfos_cim500_identity, which sends ONE unauthenticated HTTP(S)
GET "/" and, if needed, the navigation frame GET "/index.html", matching a Grundfos brand token plus
the Grundfos-distinctive GENIpro/gp2p nav marker (fail-closed). A match == a CIM 500 web UI answered ->
CONFIRMED; no markers -> NOT_APPLICABLE.

IMPORTANT -- what this does NOT claim: the CIM 500 is hardened at the credential layer. Across ALL
firmware versions it enforces a forced first-login password change, a login lockout, and password
hashing (verified in firmware). This check identifies an exposed management interface; it is NOT a
credential bypass and asserts no default/weak credential. It sends no credentials and makes no writes.

params schema (all optional):
  default_port: management web port (default 443; the module redirects :80 -> HTTPS)
  timeout:      seconds (default 5.0)
"""

from __future__ import annotations

from core.check import Check, CheckResult, CheckStatus
from core.target import Target
from core.fingerprint import probe_grundfos_cim500_identity


class GrundfosCim500WebInterfaceExposedCheck(Check):
    def probe(self, target: Target, rate_limiter=None) -> CheckResult:
        params = self.metadata.params or {}
        port = target.port or params.get("default_port", 443)
        timeout = params.get("timeout", 5.0)

        if rate_limiter is not None:
            rate_limiter.acquire(target.host)

        fp = probe_grundfos_cim500_identity(target.host, port, timeout=timeout)
        if fp.confidence != "none":
            return self._result(
                target, CheckStatus.CONFIRMED,
                description=(
                    f"A Grundfos CIM 500 Ethernet comms-module web UI answered an unauthenticated GET "
                    f"on TCP {port} ({fp.method}, {fp.confidence} confidence) -- the module's management "
                    f"interface is network-reachable. The CIM 500 bridges Grundfos pumps/controllers "
                    f"onto Modbus TCP, BACnet/IP, PROFINET, EtherNet/IP and GENIpro TCP and is the "
                    f"remote-config entry point, so an exposed interface is the exposed-ICS-web-"
                    f"management surface CISA WWS guidance says to remove from untrusted networks. The "
                    f"check only identified the interface: it sent no credentials and made no writes, "
                    f"and asserts no credential weakness (CIM 500 enforces a forced first-login password "
                    f"change + lockout across all firmware versions)."
                ),
            )
        return self._result(
            target, CheckStatus.NOT_APPLICABLE,
            description=f"no Grundfos CIM 500 web UI response ({fp.method}); not a CIM 500 management interface",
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


CHECK_CLASS = GrundfosCim500WebInterfaceExposedCheck
