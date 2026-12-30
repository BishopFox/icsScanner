"""Native check — Digi device-server identity fingerprint via ADDP, UDP 2362.

Digi device servers answer the Advanced Device Discovery Protocol (ADDP) on UDP 2362 — Digi's own
documented discovery mechanism (Digi KB; Digi One/PortServer TS user guide 92000305_E). A device
that answers the ADDP discovery request with a well-formed 'DIGI'+0x0002 (DISCOVERY_RESPONSE) reply
IS a Digi device server, so "it answered this query" and "it is identified" are the same fact. This
check therefore reuses core.fingerprint.probe_digi_addp_identity() directly (see that function's
docstring for the full sourcing note: the wire format is the public GPLv3 severach/addp reference
implementation, read this pass, not reverse-engineered or recalled) rather than duplicating it.

FINGERPRINT_ONLY, read-only, benign: the reused probe sends only the ADDP discovery request (type
0x0001). It never sends the state-changing ADDP packets the protocol also defines — STATIC_NETCONFIG
(0x0003), REBOOT (0x0005), or DHCP (0x0007) — which would reconfigure or reboot the device. No
credential is submitted. This identifies the device for inventory and CVE correlation; it does not
test the Digi PortServer / Digi One CVEs (ICSA-26-188-07), which are tracked as a candidate record.

This also finally gives the existing vendor-gated Digi checks (checks/http/digi-*-default-creds.yaml,
precondition vendor "Digi International") a real identity source — there was none before.

No CVE — asset identification, not a vulnerability. disclosure_status: public (ADDP is Digi's own
documented discovery protocol).
"""

from __future__ import annotations

from core.check import Check, CheckResult, CheckStatus
from core.fingerprint import probe_digi_addp_identity
from core.target import Target

_DEFAULT_PORT = 2362
_TIMEOUT_S = 5.0


class DigiAddpIdentityCheck(Check):
    def probe(self, target: Target, rate_limiter=None) -> CheckResult:
        port = target.port or _DEFAULT_PORT

        if rate_limiter is not None:
            rate_limiter.acquire(target.host)

        result = probe_digi_addp_identity(target.host, port=port, timeout=_TIMEOUT_S)

        if result.confidence != "high":
            return self._result(
                target, CheckStatus.NOT_APPLICABLE,
                description=f"no Digi ADDP response from {target.host}:{port} ({result.method})",
            )

        hw = result.extra.get("hw_name") or result.extra.get("name") or "?"
        mac = result.extra.get("mac", "?")
        fw = result.extra.get("firmware", "?")
        return self._result(
            target, CheckStatus.CONFIRMED,
            description=(
                f"{target.host}:{port} answered the Digi ADDP discovery request — a Digi device "
                f"server (PortServer TS / Digi One / Connect family). hardware '{hw}', firmware "
                f"'{fw}', MAC {mac}. Identity only (FINGERPRINT_ONLY); no credential submitted, no "
                f"vulnerability tested"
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


CHECK_CLASS = DigiAddpIdentityCheck
