"""Native check — Tycon Systems TPDIN identity fingerprint via the Microchip "Announce" protocol,
UDP 30303.

Tycon's TPDIN power controllers (TPDIN-SC48-20, TPDIN-Monitor-WEB2/WEB3 — the ICSA-26-351-09 /
-246-08 / -202-01 products) run Microchip's TCP/IP stack "Announce" responder on UDP 30303. Tycon's
own Discovery Tool (a stock Microchip TCPIP Discoverer) broadcasts a fixed query and each device
replies with its config, including its model name. A reply carrying the firmware-confirmed "TPDIN"
model marker IS a Tycon TPDIN device, so "it answered this query with a TPDIN model" and "it is
identified" are the same fact. This check reuses core.fingerprint.probe_tycon_tpdin_identity()
directly (see that function's docstring for the full sourcing note: the query bytes, the port, and
the model strings were all verified from the firmware sidecar sweep's own extracted bytes —
lab-notes/tycon-firmware-sweep-2026-12-24.md — not recalled).

FINGERPRINT_ONLY, read-only, benign: the reused probe sends only the Microchip Announce discovery
query, never any config-write Announce command. No credential is submitted. This identifies the
device for inventory and CVE correlation; it does not test any of the Tycon CVEs (unauthenticated
admin control, hard-coded credentials, CSRF, no-login web UI, public wolfSSL sample key), which are
state-changing or credential-dependent and tracked as a candidate record.

No CVE — asset identification, not a vulnerability. disclosure_status: public (the Microchip Announce
discovery responder is the device's own documented discovery mechanism, surfaced by Tycon's own tool).
"""

from __future__ import annotations

from core.check import Check, CheckResult, CheckStatus
from core.fingerprint import probe_tycon_tpdin_identity
from core.target import Target

_DEFAULT_PORT = 30303
_TIMEOUT_S = 5.0


class TyconTpdinAnnounceIdentityCheck(Check):
    def probe(self, target: Target, rate_limiter=None) -> CheckResult:
        port = target.port or _DEFAULT_PORT

        if rate_limiter is not None:
            rate_limiter.acquire(target.host)

        result = probe_tycon_tpdin_identity(target.host, port=port, timeout=_TIMEOUT_S)

        if result.confidence != "high":
            return self._result(
                target, CheckStatus.NOT_APPLICABLE,
                description=f"no Tycon TPDIN Announce response from {target.host}:{port} ({result.method})",
            )

        model = result.extra.get("model") or result.model or "TPDIN"
        return self._result(
            target, CheckStatus.CONFIRMED,
            description=(
                f"{target.host}:{port} answered the Microchip Announce discovery query with the "
                f"Tycon model marker '{model}' — a Tycon Systems TPDIN power controller "
                f"(TPDIN-SC48-20 / TPDIN-Monitor-WEB2/WEB3 family). Identity only (FINGERPRINT_ONLY); "
                f"no credential submitted, no vulnerability tested"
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


CHECK_CLASS = TyconTpdinAnnounceIdentityCheck
