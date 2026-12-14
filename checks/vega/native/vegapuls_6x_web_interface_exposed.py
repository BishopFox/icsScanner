"""Native check -- VEGA VEGAPULS 6X radar web interface exposed. SAFE + READ-ONLY.

The VEGA VEGAPULS 6X is a radar level sensor; its PROFINET and EtherNet/IP variants serve an Angular
single-page management web UI (device configuration over Modbus-TCP / PROFINET / EtherNet/IP). Grounded
in firmware triaged 2026-12-08: VEGAPULS 6X PROFINET (SW1080) and
EtherNet/IP (SW1077), web-app v1.1.18 -- the two builds ship a byte-identical web-app. A
network-reachable management interface is the exposed-ICS-web-management surface CISA Water and
Wastewater Sector guidance says to keep off untrusted networks.

This reuses core.fingerprint.probe_vegapuls_6x_identity, which sends ONE unauthenticated HTTP(S) GET
"/" and matches the model title (<title>VEGAPULS 6X</title>) and/or VEGA's Angular build shell
(data-beasties-container + <app-root> + the VEGA theme constant #1678c3), fail-closed. A match == a
VEGAPULS 6X / VEGA plics web UI answered -> CONFIRMED; no markers -> NOT_APPLICABLE.

IMPORTANT -- what this does NOT claim: the VEGAPULS 6X web SPA ships NO client-side secret (firmware
triage found no hardcoded credential, API key, token or private key; the only IPs are factory-default
network parameters). This check identifies an exposed management interface; it is NOT a credential
bypass and asserts no default/weak credential. It sends no credentials and makes no writes.

params schema (all optional):
  default_port: management web port (default 443; not firmware-confirmed -- point at :80 if needed)
  timeout:      seconds (default 5.0)
"""

from __future__ import annotations

from core.check import Check, CheckResult, CheckStatus
from core.target import Target
from core.fingerprint import probe_vegapuls_6x_identity


class Vegapuls6xWebInterfaceExposedCheck(Check):
    def probe(self, target: Target, rate_limiter=None) -> CheckResult:
        params = self.metadata.params or {}
        port = target.port or params.get("default_port", 443)
        timeout = params.get("timeout", 5.0)

        if rate_limiter is not None:
            rate_limiter.acquire(target.host)

        fp = probe_vegapuls_6x_identity(target.host, port, timeout=timeout)
        if fp.confidence != "none":
            return self._result(
                target, CheckStatus.CONFIRMED,
                description=(
                    f"A VEGA {fp.model} web UI answered an unauthenticated GET on TCP {port} "
                    f"({fp.method}, {fp.confidence} confidence) -- the device's management interface is "
                    f"network-reachable. The VEGAPULS 6X is a radar level sensor whose PROFINET/"
                    f"EtherNet-IP variants expose a remote device-config web UI, so an exposed interface "
                    f"is the exposed-ICS-web-management surface CISA WWS guidance says to remove from "
                    f"untrusted networks. The check only identified the interface: it sent no credentials "
                    f"and made no writes, and asserts no credential weakness (the SPA ships no client-side "
                    f"credential or key)."
                ),
            )
        return self._result(
            target, CheckStatus.NOT_APPLICABLE,
            description=f"no VEGAPULS 6X / VEGA web UI response ({fp.method}); not a VEGA management interface",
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


CHECK_CLASS = Vegapuls6xWebInterfaceExposedCheck
