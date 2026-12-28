# Authorization and scope

Read this before pointing icsScanner at anything you do not personally own. It covers getting
authorization, fixing the scope, choosing active or passive on a production network, and handling
what a run produces. For the tool's safe-mode mechanics see the Safety model in
[04-USAGE-GUIDE.md](04-USAGE-GUIDE.md); for what findings mean see [LIMITATIONS.md](LIMITATIONS.md);
for reporting a bug in the tool or a finding in a device see [SECURITY.md](SECURITY.md).

## Get authorization first

Scan only systems you own or have explicit, written permission to test. On OT networks this is not a
formality: active traffic to a fragile or safety-critical device can disrupt a physical process.

- Get authorization in writing from someone who can actually grant it for the systems in scope — the
  asset owner or plant management, not only IT.
- Name the engagement window, the hosts, and the kind of testing allowed (passive only? active
  fingerprinting? destructive checks?). Treat anything not named as out of scope.
- Keep the authorization where you can produce it during the engagement.

## The target inventory is the scope boundary

icsScanner does not sweep ranges. It acts only on hosts listed in the target inventory you pass — there
is no CIDR or subnet-scan mode, by design (see the project charter's "small known asset lists"). That
makes the inventory file your scope control: a host that is not in it is never contacted.

- List exactly the authorized hosts, with the ports you intend to touch.
- Keep the inventory under the same change control as the rest of the engagement — a host added to
  the file is a host added to scope.
- Do not drop a real (non-`.example`) inventory into `templates/`; it can carry a live target address
  into a shared tree.

## Active or passive on a live network

On a production OT network, default to passive. Passive mode (`discover sniff`) reads a SPAN/mirror
port, a TAP, or a capture file and transmits nothing, so it cannot disturb a device. It is the right
first choice whenever the network is live, fragile, or under change control. See
[EXAMPLES.md](EXAMPLES.md) §1.

Choose active probing only when the authorization covers it and you have coordinated with the
operators. Then:

- Run safe mode first (the default). It fingerprints and gates but attempts no logins or writes.
  A destructive run (`--include-destructive`, or the web UI's second confirm) is a separate decision
  that needs its own sign-off — a real login attempt against a controller is not reversible by the
  tool.
- Schedule active runs in a maintenance window, away from critical operations.
- Tell the people who watch the network — a SOC or the control-room operators — before you start, so
  your probes are not read as an attack and chased as an incident.

## Rules of engagement

- Agree a named contact on the operations side who is reachable for the whole run, and a stop
  signal both sides understand.
- Agree stop conditions up front: a device dropping offline, a process alarm, anything unexpected.
  Stop first, diagnose after.
- Rate limiting and per-target aliveness polling are always on — a target that stops answering has
  its own remaining checks aborted without pausing the rest of the run — but these are a backstop,
  not a substitute for watching the run and being ready to halt it.
- The web UI has no login and binds localhost for that reason. Do not expose it on `0.0.0.0` on a
  network others can reach.

## After the run

- A run produces a JSONL log and, optionally, an HTML or CSV report. With `--include-evidence` these
  can contain device identities, firmware versions, and captured response bytes. Handle them under the
  engagement's data-handling terms, and scrub a capture before sharing it anywhere public.
- Read findings as inventory-grade: a correlated CVE means the device matches an affected profile, not
  that it was exploited. Confirm against the vendor's own advisories before acting on severity
  ([LIMITATIONS.md](LIMITATIONS.md)).
- Report findings in a scanned device to that vendor under their coordinated-disclosure policy, or to
  a national CERT / CISA where appropriate — not through this project ([SECURITY.md](SECURITY.md)).
