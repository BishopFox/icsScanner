"""Native check — Sixnet / Red Lion BlueTree Wireless cellular modems (BT-5xxx/6xxx) ship
hardcoded factory accounts (CVE-2016-4521 / ICSA-16-147-02, Neil Smith): dormant Linux user
accounts with hardcoded passwords, affected < 3.8.21 (and 3.9.x < 3.9.8).

This check is fingerprint-only by design (status FINGERPRINT_ONLY, never CONFIRMED). The firmware's
baked /etc/shadow confirms the accounts — root, admin, bluetree, bttest, atcmd — and that Telnet is
enabled by default (S41telnetd / inetd.conf), but this project did NOT independently crack the
switch/modem account passwords (the md5crypt/DES hashes resisted the local wordlist pass; the
plaintext values are the ones documented in CVE-2016-4521). Rather than attempt a login with
unknown credentials — or over-claim a credential this project has not verified — the check confirms
the device's identity via the benign pre-auth Telnet banner and reports it as likely affected by the
public advisory, leaving credential confirmation to the advisory. No login is attempted; the probe
only reads the banner the server sends on connect.

Reuses core.fingerprint.probe_sixnet_bluetree_identity (the same banner match registered as an
active identity probe), so the detection logic lives in exactly one place.

params schema:
  timeout:       per-connection banner-read timeout in seconds (default 5.0)
  default_port:  fallback Telnet port if the target doesn't specify one (default 23)
"""

from __future__ import annotations

from core.check import Check, CheckResult, CheckStatus
from core.fingerprint import probe_sixnet_bluetree_identity
from core.target import Target


class SixnetBluetreeFingerprintCheck(Check):
    def probe(self, target: Target, rate_limiter=None) -> CheckResult:
        params = self.metadata.params or {}
        timeout = params.get("timeout", 5.0)
        port = target.port or params.get("default_port", 23)

        if rate_limiter is not None:
            rate_limiter.acquire(target.host)
        result = probe_sixnet_bluetree_identity(target.host, port, timeout)

        if result.is_known():
            return self._result(
                target,
                CheckStatus.FINGERPRINT_ONLY,
                description=(
                    f"BlueTree Wireless cellular modem identified by its pre-auth Telnet banner on "
                    f"TCP:{port} ({result.model}). This product family ships hardcoded factory "
                    f"accounts (root/admin/bluetree/bttest/atcmd) with Telnet enabled by default — "
                    f"CVE-2016-4521 / ICSA-16-147-02, affected < 3.8.21 (3.9.x < 3.9.8). Reported "
                    f"fingerprint-only: device identity confirmed, factory-credential values not "
                    f"independently verified by this scanner (see the advisory)."
                ),
            )
        return self._result(
            target,
            CheckStatus.NOT_APPLICABLE,
            description=f"no BlueTree Wireless identity in the Telnet banner on TCP:{port}",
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


CHECK_CLASS = SixnetBluetreeFingerprintCheck
