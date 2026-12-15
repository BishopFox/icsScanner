"""Generic native check — HTML form-based login default-credential test. Distinct from
checks/http/native/basic_auth_default_creds.py: that module speaks HTTP Basic Auth (an
Authorization header, no page content involved). This module POSTs a standard
application/x-www-form-urlencoded form body — the common case for embedded ICS web UIs whose
login is a visible HTML page (a "User ID"/"Password" form, or a password-only field) rather than
a browser-native credential prompt.

Built 2026-08-19 after THREE separate candidates in one sweep pass (MHI SC-WBGW256, Yaskawa
V1000, Omron CJ1M) all turned out to need exactly this and none could be built —
this project had no form-POST executor at all. Building it here removes the missing
CAPABILITY; it does NOT retroactively unblock any of those three specific candidates, since none
of them has a confirmed HTML form field name or POST target yet (only rendered screenshots or
partial documentation) — that's still a separate, per-vendor research task for whoever picks
each one up next.

Reusable across vendors: field names, path, credentials, and success criteria all come from
CheckMetadata.params, not per-vendor Python — same convention as every other *_default_creds.py
executor in this project.

DESTRUCTIVE: same reasoning as every other credential-testing check here — real
authentication-attempt traffic, lockout risk on devices that implement one.

REQUIRED EXPLICIT SUCCESS CRITERIA — a deliberate design choice, not an oversight. Unlike
telnet_default_creds.py's weak "no failure keyword seen = success" fallback, this executor
requires the check YAML to configure at least one of `success_status` or `success_indicators`.
Real gap this avoids: while building the SEL relay Telnet check this same session, the shared
telnet executor's weak fallback almost shipped a false CONFIRMED on an ambiguous/empty response
before a `success_indicators` requirement was added to that specific check's params. HTML form
logins have an even wider variety of "did it work" signals than telnet prompts (redirect vs.
200-with-different-body vs. a session cookie) — baking the stricter requirement into the
executor itself, rather than trusting every future check author to remember to add
success_indicators, closes that whole class of risk at the source.

KNOWN LIMITATION, deliberately not built: only application/x-www-form-urlencoded is supported
(the standard HTML form encoding — sufficient for every login form found so far). No cookie-jar
or multi-step session handling (e.g. fetching a CSRF token via GET before POSTing) — none of the
three motivating candidates were confirmed to need one, and building that now would be
speculative complexity for a requirement no real candidate has actually demonstrated yet. Add it
if a future candidate needs it, not preemptively.

params schema:
  path:                 URL path to POST to, e.g. "/login" or "/cgi-bin/login.cgi"
  password_only:        bool, default false. Set true for password-only forms (no username
                         field at all) — same convention as telnet_default_creds.py's flag of the
                         same name.
  username_field:       form field name for the username, e.g. "userid" — required unless
                         password_only is true
  password_field:       form field name for the password, e.g. "password" — always required
  credentials:           list of [username, password] pairs, tried in order — stops at first
                         success. For password_only forms, username is ignored (conventionally ""
                         in the YAML).
  success_status:       optional HTTP status code that means "authenticated" (e.g. 302 for a
                         post-login redirect)
  success_indicators:    optional list of substrings, case-insensitive, expected in the response
                         BODY on success (e.g. a dashboard page's title)
  failure_indicators:    optional list of substrings, case-insensitive, expected on failure
                         (e.g. "Invalid Password") — checked before success_indicators
  https:                 bool, use HTTPS instead of HTTP (default: false)
  default_port:          fallback port if the target doesn't specify one (default 80, or 443 if
                         https)
  timeout:               per-request timeout in seconds (default 5.0)

  At least one of success_status / success_indicators MUST be set, or the check returns ERROR
  immediately (a configuration error, not a probe result) rather than guessing.
"""

from __future__ import annotations

import http.client
import ssl
import urllib.parse

from core.check import Check, CheckResult, CheckStatus
from core.target import Target

_UNVERIFIED_TLS_CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_UNVERIFIED_TLS_CONTEXT.check_hostname = False
_UNVERIFIED_TLS_CONTEXT.verify_mode = ssl.CERT_NONE


class FormPostDefaultCredsCheck(Check):
    def probe(self, target: Target, rate_limiter=None) -> CheckResult:
        params = self.metadata.params or {}
        credentials = params.get("credentials", [])
        path = params.get("path")
        paths = params.get("paths") or ([path] if path else [])  # try each; supports product variants with different login paths
        password_only = params.get("password_only", False)
        username_field = params.get("username_field")
        password_field = params.get("password_field")
        success_status = params.get("success_status")
        success_indicators = params.get("success_indicators")
        failure_indicators = params.get("failure_indicators")
        extra_fields = params.get("extra_fields") or {}  # static form fields some logins require (e.g. submit=LOGIN)
        use_https = params.get("https", False)
        port = target.port or params.get("default_port", 443 if use_https else 80)
        timeout = params.get("timeout", 5.0)

        if not credentials:
            return self._result(target, CheckStatus.ERROR, description="check has no credentials configured in params")
        if not paths:
            return self._result(target, CheckStatus.ERROR, description="check has no path/paths configured in params")
        if not password_field:
            return self._result(target, CheckStatus.ERROR, description="check has no password_field configured in params")
        if not password_only and not username_field:
            return self._result(target, CheckStatus.ERROR, description="check has no username_field configured in params (set password_only:true if this form has no username field)")
        if success_status is None and not success_indicators:
            return self._result(target, CheckStatus.ERROR, description="check has neither success_status nor success_indicators configured — explicit success criteria are required, not guessed")

        # success_status may be a single code or a list (e.g. [301, 302] for product variants that
        # redirect with different codes); normalize to a set for membership testing.
        success_statuses = (set(success_status) if isinstance(success_status, (list, tuple))
                            else ({success_status} if success_status is not None else set()))
        for p in paths:
            for username, password in credentials:
                if rate_limiter is not None:
                    rate_limiter.acquire(target.host)
                outcome = self._try_one(
                    target.host, port, p, username, password, password_only,
                    username_field, password_field, success_statuses, success_indicators,
                    failure_indicators, use_https, timeout, extra_fields,
                )
                if outcome == "auth_ok":
                    return self._result(
                        target,
                        CheckStatus.CONFIRMED,
                        description=f"default credential '{username}:{password}' accepted at {p}",
                    )

        return self._result(
            target,
            CheckStatus.NOT_APPLICABLE,
            description=f"none of {len(credentials)} tested default credential(s) were accepted at {', '.join(paths)}",
        )

    def _try_one(
        self, host, port, path, username, password, password_only,
        username_field, password_field, success_statuses, success_indicators,
        failure_indicators, use_https, timeout, extra_fields=None,
    ) -> str:
        conn = None
        try:
            fields = dict(extra_fields or {})  # static fields first; credential fields take precedence
            fields[password_field] = password
            if not password_only:
                fields[username_field] = username
            body = urllib.parse.urlencode(fields)

            if use_https:
                conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=_UNVERIFIED_TLS_CONTEXT)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.request(
                "POST", path, body=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            resp = conn.getresponse()
            resp_body = resp.read()
            # Include the status line + response headers (Location, Set-Cookie, ...) + body in the
            # searchable text, so success/failure markers that live in HEADERS — e.g. Set-Cookie:
            # auth=fail, or a redirect Location carrying ?type=error — are matched, not only ones that
            # appear in the HTML body.
            header_text = f"HTTP {resp.status} {resp.reason}\n" + "\n".join(f"{k}: {v}" for k, v in resp.getheaders())
            resp_text = (header_text + "\n\n" + resp_body.decode("latin-1", errors="replace")).lower()

            if failure_indicators and any(f.lower() in resp_text for f in failure_indicators):
                return "auth_failed"
            if success_statuses and resp.status in success_statuses:
                return "auth_ok"
            if success_indicators and any(s.lower() in resp_text for s in success_indicators):
                return "auth_ok"
            return "auth_failed"
        except (OSError, http.client.HTTPException):
            return "conn_error"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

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


CHECK_CLASS = FormPostDefaultCredsCheck
