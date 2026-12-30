"""Field-device vs. client-software scope filter, shared by the EU (core/euvd_feed.py) and JP
(core/jvn_feed.py) ingest feeds.

WHY SHARED (deliberately, unlike the per-feed CWE allowlists which core/jvn_feed.py keeps as an
independent sibling literal): this is a single cross-feed SCOPE policy, not a per-source tuning knob.
The EU and JP feeds must apply the SAME field-device scope so JP coverage mirrors EU coverage
(user decision 2026-12-24) — one source of truth is correct here precisely because the two feeds are
required to agree, whereas a CWE allowlist is each feed's own lever.

THE PROBLEM this solves: EUVD/JVN query by vendor, and a diversified ICS vendor (Siemens, Schneider,
Mitsubishi, Omron) files far more CVEs for PC / engineering / design / management / mobile SOFTWARE
than for field devices. A vendor refresh that imported everything would flood the human-review
candidate queue with ~90% non-field software — exactly the `client-software` disposition that
core/out_of_scope_list.py already defines as "PC/engineering/design software rather than a device
service", which this project leaves as index records, not candidate checks. This filter keeps only
entries whose product looks like a network-reachable field device.

HOW: a substring exclusion list (case-insensitive) of software/engineering/management/mobile/
simulation product markers, validated against a real 2026 EUVD batch (203 distinct Siemens/Schneider/
Mitsubishi/Omron products: 48 field devices kept, 64 software dropped, see
lab-notes/csaf-coverage-gap-assessment-2026-12-23.md). It EXCLUDES on evidence (observed product
names), and errs toward INCLUDING when unsure (a human still reviews every surviving candidate):
an unknown/foreign-language product name is kept, not dropped. This is noise reduction, not a verdict.

KNOWN LIMITATION (flagged, not hidden): a combined advisory whose product string names both a
controller AND its engineering software (e.g. "... NJ-series ... 'Sysmac Studio' ...") is dropped by
the 'studio' marker even though it also covers a device — accepted as a minor false-negative for a
noise-reduction pass; the entry still lives in EUVD/JVN for a targeted lookup. Likewise a software
product whose name carries no software token slips through to the review queue.
"""

from __future__ import annotations

# Case-insensitive substrings that mark a product as PC/engineering/design/management/mobile/
# simulation SOFTWARE (not a field device). Two groups: generic software-type tokens that generalize
# across vendors, then specific named software families those tokens miss. Extend as new noise shows
# up in a refresh. NOTE: deliberately NOT using bare "server" (would drop real device/terminal
# servers) or bare "manager"/"agent" (too broad); specific software names cover those cases instead.
CLIENT_SOFTWARE_MARKERS: tuple[str, ...] = (
    # generic software / engineering / management / mobile / simulation tokens
    "software", "studio", "designer", "programmer", "configurator", "config tool",
    "configuration tool", "historian", " suite", "workbench", "toolbox", " sdk", "client library",
    ".net", "simulation", "plcsim", "scout", "fleetmanager", "monitoring software", "app publisher",
    "device kit", "virtual device", "for android", "for ios", "webstation", "web client",
    "clickonce", "information server", "engineering suite", "setting application", "setting software",
    "setting(", "data transfer", "tool package", "field utility", "dtm", "remote hmi",
    "enterprise server", "opc factory server", "opc ua server", "expert",
    # specific named software families the generic tokens miss
    "cx-", "gx works", "gx developer", "softgot", "sysmac-se", "wincc", "step 7", "simocode es",
    "polarion", "mendix", "teamcenter", "tecnomatix", "capital embedded", "genesis", "iconics",
    "mc works", "analytix", "mobilehmi", "ecostruxure", "clearscada", "powerchute", "poweract",
    "powerattendant", "wonderware", "desigo cc", "building x", "siveillance", "freqship", "milco.s",
    "ros#", "debsbom", "meta-iot2050", "crossbow", "vampset", "fsi manager", "data center expert",
    "power build rapsody",
)


def is_field_device(product: str) -> bool:
    """True if `product` looks like a network-reachable field device (keep it), False if it looks
    like PC/engineering/design/management/mobile/simulation software (drop it). An empty or
    'unknown' product is kept (True) — unclassifiable, so leave it for human review rather than
    silently dropping it."""
    if not product:
        return True
    pl = product.lower()
    return not any(marker in pl for marker in CLIENT_SOFTWARE_MARKERS)
