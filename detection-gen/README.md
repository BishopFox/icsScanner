# detection-gen

Generates network-detection templates (Sigma, Splunk ESCU, Suricata, and three Zeek modes) from
icsScanner's own check YAML files — so every ICS/OT vulnerability icsScanner can actively probe for
also ships with a starting-point detection an analyst can deploy passively, in their own SIEM/IDS,
without writing one from scratch.

## Status

Most icsScanner checks that carry hand-authored `detection_hints:` metadata render across seven
formats: Sigma, Splunk ESCU, Suricata, a Zeek byte signature (`.sig`), a Zeek ATT&CK-for-ICS NOTICE
policy, a field-level Zeek protocol-event policy, and a Zeek connection-concurrency policy. Output
is validated against the REAL tooling for each format: `pySigma`, the community `idstools` Suricata
parser (and `suricata -T` loads the rules), and `contentctl==5.6.0` (a clean `contentctl validate`).

The generator is disclosure-aware: by default it renders only checks whose `disclosure_status` is
public or disclosed-fixed, so no detection rule is produced for an embargoed finding. Pass
`--include-undisclosed` to render the whole corpus locally. A coverage gate makes a run exit
non-zero if any real (non-candidate) check produces no template and states no reason — every check
is either detected or carries a `detection_hints.status` (not_wire_detectable / awaiting_capture /
intentionally_omitted) explaining the absence. Each run prints a coverage table listing every
check that produced no template, with its reason.

## Design, in one paragraph

For each check, two independent template types are generated per format: **narrow** (this
scanner's own literal probe bytes — e.g. the exact credential string it tries) and **broad** (the
underlying vulnerability class in general — e.g. any login attempt with that credential shape,
not just this scanner's specific guess). A check may have no broad signature at all (an
intentional, honest design choice, not a bug) — see the Beckwith M-3425A check's empty
`broad.patterns: []` for a real example; the generator produces zero broad templates for it
rather than inventing a fake one.

`detection_hints:` lives directly in icsScanner's own check YAML (versioned with the check
itself), not in a separate detection-gen-side metadata store — a hybrid design where a check
without hints yet is a real, honestly-reported gap (`has_hints` is `False`), not silently treated
as "no vulnerability exists here."

When a `narrow`/`broad` block lists more than one pattern it must declare `match: any` (alternatives
— one request carries one of them, OR-ed across formats) or `match: all` (co-occurrence — one
request carries all of them, AND-ed). The generator rejects a multi-pattern block that omits it, so
the three formats can't silently disagree. A raw-L2 protocol with no IP (e.g. PROFINET DCP, EtherType
0x8892) isn't expressible as a Suricata rule or a Zeek byte signature; such a check carries a
`protocol_event.packet_analyzer` block instead, and the faithful detector is a Spicy packet analyzer
under `analyzers/` (see `analyzers/profinet-dcp/`) that the `zeek-protocol` renderer drives.

## Usage

```
python3 generate.py --checks-dir ../checks --out output/
python3 generate.py --checks-dir ../checks --check-id <check_id> --formats sigma,escu
```

## Testing

The generator ships with offline smoke tests that read the real checks from `../checks/` and validate
renderer output with `pysigma`, `idstools` and `contentctl`. A full `contentctl validate` run needs a
scaffolded content pack and is not part of the automated suite. See the top-level README for how to
run the project's tests.
