# ics-advisory-tracker

[![CI](https://github.com/sarnikp/ics-advisory-tracker/actions/workflows/ci.yml/badge.svg)](https://github.com/sarnikp/ics-advisory-tracker/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

**Which of my OT assets are hit by this week's CISA ICS advisories, and which should I fix first?**

`ics-advisory-tracker` mirrors CISA's ICS advisories in machine-readable
[CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html) format, matches every affected product
and version range against your OT asset inventory, and ranks the results using CVSS, the
[CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalogue,
[FIRST EPSS](https://www.first.org/epss/) and the asset's own criticality and network exposure.

It is a pure-Python CLI with **no third-party dependencies**, works **fully offline** once the feeds are synced
(the normal case for air-gapped OT networks), and every match and score comes with the reasons behind it.

```
$ ics-advisory-tracker scan samples/inventory.csv --advisories samples/advisories \
    --kev samples/kev-sample.json --epss samples/epss-sample.csv -o report.html -o report.md
wrote report.html (html)
wrote report.md (markdown)
26 findings on 13/16 assets from 14 advisories | P1:3 P2:3 P3:16 P4:4
```

| Pri | Score | Asset | Installed | Advisory | CVE | CVSS | KEV | Match |
|---|---|---|---|---|---|---|---|---|
| P1 | 98.5 | EWS-02 Unitronics engineering laptop | VisiLogic 9.8.65 | ICSA-23-348-15 | CVE-2023-6448 | 9.8 | yes | exact |
| P1 | 73.1 | EWS-03 Siemens tooling PC | Siemens Software Center 4.0.2 | ICSA-26-295-03 | CVE-2026-110936 | 6.7 | yes | exact |
| P1 | 73.0 | GC-01 Gas chromatograph | Rosemount GC700XA 4.1.5 | ICSA-24-030-01 | CVE-2023-46687 | 9.8 |  | contains |
| P2 | 60.0 | SCADA-01 SCADA server | FactoryTalk View SE v12.0 | ICSA-24-165-16 | CVE-2024-37367 | 8.6 |  | exact |
| P3 | 45.8 | RTR-001 Remote access router | SCALANCE M874-3 8.1 | ICSA-25-072-07 | CVE-2025-23384 | 3.7 |  | part_number |

Full example output: [`docs/example-report.md`](docs/example-report.md), [`docs/example-report.html`](docs/example-report.html)
(download and open in a browser: filterable, sortable, light/dark), [`docs/example-report.csv`](docs/example-report.csv).

## Why

CISA publishes several ICS advisories a week, each listing dozens of product variants and version ranges.
Reading them by hand against a spreadsheet of PLCs, HMIs, RTUs and engineering workstations does not scale, and
CVSS alone is a poor way to order the work: a 6.7 that is actively exploited on an engineering workstation matters
more than a 9.8 on an isolated level 1 device with no known exploit. This tool automates the matching and makes the
ordering explicit.

## Install

```bash
pip install git+https://github.com/sarnikp/ics-advisory-tracker
# or, from a clone
pip install -e ".[dev]"
```

Python 3.10+. No runtime dependencies.

## Usage

### 1. Sync the feeds (on a connected machine)

```bash
ics-advisory-tracker sync --since 2022-01-01     # ICS advisories updated since a date
ics-advisory-tracker sync --limit 200            # or just the 200 most recently updated
ics-advisory-tracker sync                        # or everything (~3,500 ICSA files)
```

This writes `.iat-data/csaf/<year>/icsa-*.json` from
[cisagov/CSAF](https://github.com/cisagov/CSAF) and `.iat-data/kev.json`. Syncs are incremental: the provider's
`changes.csv` is compared with `.iat-data/.sync-state.json`, so only new or revised advisories are downloaded.
Medical advisories (ICSMA) are skipped unless you pass `--include-medical`.

Copy `.iat-data/` across the air gap if the scan runs inside the OT network.

### 2. Scan your inventory

```bash
ics-advisory-tracker scan inventory.csv -o reports/report.html -o reports/report.md
ics-advisory-tracker scan inventory.json --fetch-epss --min-priority P2 -f csv > worklist.csv
```

| Option | Meaning |
|---|---|
| `--advisories PATH...` | CSAF files/directories (default `.iat-data/csaf`) |
| `--kev FILE` | KEV catalogue JSON (default `.iat-data/kev.json`) |
| `--epss FILE` | EPSS scores: FIRST bulk CSV, `.csv.gz`, or JSON |
| `--fetch-epss` | Fetch EPSS for just the matched CVEs from `api.first.org` |
| `-o FILE` | Output file, repeatable. Format from the extension: `.html`, `.md`, `.csv`, `.json`. `-` = stdout |
| `--min-priority P2` | Only report P1 and P2 |
| `--confirmed-only` | Drop matches whose installed version could not be checked |
| `--fail-on P1` | Exit code 3 if any P1 exists, for CI or scheduled jobs |

### 3. Inspect a single advisory

```bash
ics-advisory-tracker advisory .iat-data/csaf/2024/icsa-24-116-01.json
```

## Inventory format

CSV or JSON (a list, or an object with an `assets` / `devices` list). Column names are matched case-insensitively
against aliases, so most exports work as they are:

| Field | Accepted names | Required |
|---|---|---|
| vendor | vendor, manufacturer, make, oem | yes |
| model | model, product, product_name, device_model, type | yes |
| version | version, firmware, firmware_version, fw, software_version, revision | strongly recommended |
| part_number | part_number, order_number, mlfb, catalog_number, article_number, sku | optional, best match signal |
| asset_id, name | asset_id, id, tag / name, hostname | optional |
| zone | zone, purdue_level, level, segment (e.g. `Level 1`, `L2`, `3.5`, `DMZ`) | optional, used for scoring |
| criticality | criticality, priority (`low`/`medium`/`high`/`critical` or 1-5) | optional, used for scoring |
| internet_exposed | internet_exposed, internet_facing, remote_access (`yes`/`true`/`1`) | optional, used for scoring |
| ip, site, owner | | optional, shown in reports |

See [`samples/inventory.csv`](samples/inventory.csv) for a fictional 16-asset plant.

When a field has several matching columns, each row uses the first non-empty one, and every model-like column
(`model`, `product_name`, ...) is tried during matching. So `model = BMX P34 2020` and `product_name = Modicon M340`
both get a chance to match an advisory. List values in JSON are joined with `;`.

### Using passive discovery output

The `assets.csv` / `inventory.json` written by
[ot-asset-inventory](https://github.com/sarnikp/ot-asset-inventory) loads with no conversion:

```bash
ot-asset-inventory ...                      # produces assets.csv from a capture
ics-advisory-tracker scan assets.csv -o report.html
```

Its `part_number` (Siemens MLFB), `firmware`, `purdue_level` (`L1 (inferred)`) and `name` columns are used directly.
Passive capture cannot tell criticality or internet exposure, so those default to `medium` / `no`. Add the columns
yourself to sharpen the ranking. Devices the capture could not identify (no vendor and no model) are skipped.
[`samples/ot-asset-inventory-export.csv`](samples/ot-asset-inventory-export.csv) is an example export used in the tests.

## How matching works

1. **Vendor gate.** Names are normalised (`Siemens AG` = `Siemens`, `Allen-Bradley` = `Rockwell Automation`,
   `Mitsubishi Electric Corporation` = `Mitsubishi Electric`). Products are only compared when vendors agree.
2. **Product match**, strongest first:
   - `part_number`: the asset's order number (e.g. Siemens MLFB `6ES7214-1AG40-0XB0`) appears in the CSAF product name
   - `catalog_number`: a catalogue-number-like token in the model (e.g. `1769-L33ER`) appears in the product name
   - `exact`: normalised model equals the advisory's product name
   - `contains`: one name contains the other (`Rosemount GC700XA` ~ `GC700XA`), minimum 4 characters
   - `tokens`: all significant tokens of the advisory name appear in the model, or Jaccard overlap >= 0.75
3. **Version check** against the CSAF range. Handles `vers:` ranges (`vers:intdot/<4.3.10`, `vers:all/*`),
   legacy operators (`<V4.7`, `>=12.0.1|<=12.0.14`), exact `product_version` entries and vendor quirks like
   `V34.02`, `1.58L` or `3.08.04-s01`.
   - inside the range: **affected**
   - outside the range: dropped
   - asset has no version, or the range is prose (`<=B13__without_Special_Modification_Patch...`):
     reported as **unverified** ("verify version") instead of being silently dropped
4. **Product status.** Only `known_affected` (and `under_investigation`, as unverified) count. `fixed` entries in the
   same advisory are reported as **Fixed in** versions; the best remediation (`vendor_fix` > `workaround` > `mitigation`)
   is attached.
5. One finding per asset, advisory and CVE, keeping the strongest match.

## How prioritisation works

The score is a transparent sum, and every finding lists the reasons that produced it:

```
score = CVSS x 5                               (0-50)
      + 30 if in CISA KEV (+5 known ransomware use)
      + EPSS percentile x 15                   (0-15)
      + 15 if AV:N and the asset is internet exposed
      +  5 if AV:N and the asset sits at Purdue level 3 or higher / DMZ
      -  5 if the CVE needs local or physical access
score x criticality (low 0.8, medium 1.0, high 1.2, critical 1.25)
score x 0.9 if the version could not be confirmed
```

| Tier | Rule | Meaning |
|---|---|---|
| P1 | score >= 70, or a confirmed KEV hit | Act now |
| P2 | score >= 50; unconfirmed KEV hits never drop below P2 | Next maintenance window |
| P3 | score >= 30 | Mitigate (segmentation, access control) and monitor |
| P4 | everything else | Track |

In OT, "fix" often means a compensating control until the next outage. The tiers are deliberately framed around
maintenance windows rather than patch SLAs.

## Scheduled scans

[`.github/workflows/weekly-scan.yml.example`](.github/workflows/weekly-scan.yml.example) runs a weekly sync and scan
in a **private** repository that holds your real inventory, uploads the report as an artifact, and fails the job
(so you get notified) when a P1 appears. Never commit a real OT inventory to a public repository.

## Project layout

```
src/ics_advisory_tracker/
  csaf.py        CSAF 2.0 parser (product tree, product status, scores, remediations)
  versions.py    vendor version parsing and range evaluation
  inventory.py   CSV/JSON inventory loader with column aliases
  matcher.py     vendor/product/version matching
  feeds.py       CSAF sync (incremental), KEV and EPSS loaders
  prioritize.py  scoring and P1-P4 tiers
  report.py      Markdown, HTML, CSV, JSON output
  cli.py         command line interface
samples/         14 real CISA CSAF advisories, a KEV subset, illustrative EPSS values, a fictional plant inventory
tests/           pytest suite (versions, CSAF parsing, matching, inventory, scoring, CLI)
```

## Limitations

- Matching is name-based. Vendors describe the same product differently across advisories, so a model string that
  does not resemble the advisory text will be missed. Adding order/part numbers to the inventory helps most.
- Some CSAF version ranges are free text and cannot be evaluated; those findings are marked unverified.
- `samples/epss-sample.csv` contains illustrative values for the demo. Use `--fetch-epss` or the FIRST bulk file for
  real scores.
- This is a triage aid, not an authority. Always confirm against the vendor advisory before acting, and test changes
  to production OT systems according to your site's management-of-change process.

## Data sources and licensing

- CISA ICS advisories (CSAF): [github.com/cisagov/CSAF](https://github.com/cisagov/CSAF). The files in
  `samples/advisories/` are unmodified copies for testing.
- CISA KEV: [cisa.gov](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), mirrored at
  [github.com/cisagov/kev-data](https://github.com/cisagov/kev-data). The tool tries cisa.gov first, then the mirror.
- EPSS: [FIRST](https://www.first.org/epss/).

Code is MIT licensed. All inventory data in this repository is fictional.
