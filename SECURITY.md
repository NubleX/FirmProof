# Security policy

## Reporting a vulnerability

Email **info@idarti.com** (Czech or English), the contact published in https://idarti.com/.well-known/security.txt.
Please do not open a public issue for a vulnerability.

- Coordinated disclosure: we ask for 90 days, or until a fix ships, before publication.
- We confirm receipt within 5 working days and keep you informed until the issue is resolved.
- Reports about a third-party device listed in the ledger belong with that device's vendor; we can help route them.

## Scope

This repository and the services it deploys: the scoring engine (`packages/scoring`), the CVE oracle
(`services/cve-oracle`), the console at https://iot.idarti.com and its data files. Social engineering, denial of
service and third-party hosting are out of scope.

## Bounties

There is no paid bounty programme yet. The planned design (commit and reveal, escrow, embargo) is in
`docs/specs/2026-11-15-firmproof-multichain-design.md`, section 8.

## Score corrections

If a score or a CVE-to-device mapping is wrong, write to the same address with the device id and the evidence.
Corrections are fixed at the source (the mapping or the formula) and appear in the next snapshot.
