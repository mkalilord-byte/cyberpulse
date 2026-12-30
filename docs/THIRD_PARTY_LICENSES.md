# Third-party software and license inventory

CyberPulse is licensed under **GNU Affero General Public License v3.0 or later** (SPDX: `AGPL-3.0-or-later`). This file records third-party runtime/build dependencies separately; their own license terms remain applicable.

## Frontend

The checked-in `frontend/package-lock.json` declares the following license identifiers for resolved packages:

- MIT
- Apache-2.0
- ISC
- BSD-3-Clause
- MPL-2.0

Notable packages in the lockfile include React and React DOM (MIT), Vite and its React plugin (MIT), TypeScript (Apache-2.0), Lucide React (ISC), and Lightning CSS (MPL-2.0). The lockfile is the source of truth for exact package versions and per-package license metadata. Re-run the automated inventory after every dependency update.

## Python backend and collector

Direct dependencies are pinned in:

- `backend/requirements.txt`
- `collector/requirements.txt`

Python requirements are not accompanied by a complete transitive lockfile. Therefore, the exact transitive dependency license inventory must be generated from the installed environment by CI using `pip-licenses`. Do not treat this document as a substitute for that generated report.

## Automated checks

The CI workflow inventories all resolved frontend packages using `license-checker` and all installed Python packages using `pip-licenses`. Review new, changed, unknown, dual, source-available, or copyleft licenses before accepting dependency updates.

The presence of a dependency in this inventory is not legal advice or a blanket compatibility determination. Review each dependency's actual license text, linking/combination model, notices, attribution, and any additional terms before redistributing CyberPulse.

## Third-party data and services

The software license does not grant rights to third-party threat feeds, datasets, trademarks, logos, or API services. Each source retains its own terms and attribution requirements. Operators must independently comply with source-specific terms, rate limits, privacy requirements, and commercial-use restrictions.
