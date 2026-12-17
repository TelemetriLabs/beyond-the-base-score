# Beyond the Base Score

Collected 2026-12-17. Exploratory descriptive analysis, not a representative industry study.

## Selection
Source: CISA's official CSAF repository, https://github.com/cisagov/CSAF.

Index: https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/index.txt.

Select distinct paths matching 2026/icsa-26-DDD-NN.json, sort descending lexicographically, take first 50. Exclude ICSMA identifiers (not all medical-related products necessarily excluded). This is a reproducible advisory-ID selection, not selection by original vendor publication or last revision dates. Selected paths and the verified source revision are provided. Advisory IDs span 2026-11-17 to 2026-12-15; original vendor release dates may precede that window. All 50 fetched successfully. CSAF sources include republished vendor advisories. SHA-256 hashes and a verified source revision are provided because the source branch may change.

## Units and scoring
Retain every published CSAF CVSS score object. All 134 contained a CVSS 3.1 score and vector; this does not establish that other CVSS versions are absent in human-readable advisories or other sources. 132 distinct advisory–CVE pairs represent 127 unique CVEs. For the unique-CVE summary, choose the highest observed base score per CVE, retaining all product-specific records separately. No scores independently recomputed or validated beyond parsing and version checks. A single CVE has distinct observed scores/vectors. The original product IDs resolve in the corresponding raw CSAF document.

Severity: 0 None, 0.1–3.9 Low, 4.0–6.9 Medium, 7.0–8.9 High, 9.0–10.0 Critical.
Matched 7.5 subset: exact AV:N/AC:L/PR:N/UI:N/S:U; exactly one of C/I/A is H, remaining two N. Other 7.5 scores are excluded from this matched comparison.
Interpretation: CVSS impact metrics concern affected technical components, not measured plant/process consequences. No inference about exploitation probability, deployed reachability, safety risk or operational outage is warranted. Sample is vendor- and advisory-clustered (28 of 50 titles begin Siemens; some advisories contain many CVEs). No comparison to global prevalence.

Reference: https://www.first.org/cvss/v3-1/specification-document

Reference: https://www.first.org/cvss/v3-1/user-guide

## Reproduction

Requires Python 3. No external Python dependencies.

Run:

    python3 fetch.py
    python3 analyze.py

The retrieval script downloads advisory snapshots from the
following verified CISA CSAF commit:

`658ae1338b4ada1f085c39f0dc86fa234f87f640`

All 50 advisory snapshots and the source index were verified
against this revision on 2026-12-17.

The retrieval script validates each advisory against its
original SHA-256 hash before saving it.

Original advisory snapshots and the source index are retained
locally but are not redistributed in this repository.

Exact reproduction depends on continued upstream availability.


## Key findings

- 66.9% (85/127) of sampled unique CVEs have a High or
  Critical CVSS v3.1 base severity.
- 48.6% (17/35) of medium-severity CVEs have a High
  integrity or availability impact rating.
- Ten CVEs share a base score of 7.5 and identical
  exploitability and scope metrics, but differ in their
  impact profiles: seven availability-only, two
  confidentiality-only, and one integrity-only.

These observations illustrate why standardized vulnerability
severity should be considered alongside asset function,
deployment context and potential operational consequences.

## Attribution

Analysis by TelemetriLabs LTD.

Original advisory records originate from CISA's CSAF
repository and may contain material from third-party vendors.
Their inclusion does not imply endorsement by CISA or the
affected vendors.

https://www.telemetrilabs.com

## Licensing

Original analysis and retrieval scripts are licensed under
the MIT License (see LICENSE).

Original documentation and publication graphics are licensed
under Creative Commons Attribution 4.0 International:
https://creativecommons.org/licenses/by/4.0/

Third-party advisory material and source-derived data remain
subject to applicable upstream rights and terms. TelemetriLabs
does not claim ownership of third-party material or grant
additional rights over it.
