# CVE guide

The **Published CVEs** section is reserved for vulnerabilities you discovered and
that have an **officially assigned CVE identifier** with permission to disclose.
It is not a place for placeholders, unassigned reservations or third-party CVEs.

Every record published here must be a real, assigned CVE. Example values in
this guide are format illustrations only and must never be published.

## Before writing

Confirm all of the following:

- A CNA or MITRE has assigned the identifier (`CVE-YYYY-NNNN`).
- The vendor advisory or CVE record is public, or disclosure is permitted.
- The affected and patched versions are accurate.
- The CVSS vector, score and version are agreed and reproducible.
- The CWE classification is defensible.
- Any proof of concept is safe to publish and approved by the maintainer.
- Embargo terms and coordinated disclosure dates are respected.

If any item is uncertain, keep the article `restricted` or `review`. Never publish
an unassigned identifier as if it were a CVE.

## Required metadata

```yaml
categories:
  - CVE
disclosure:
  cve_id: CVE-2026-12345
  published: true
  advisory_url: https://vendor.example/advisories/EXAMPLE-2026-001
visibility:
  cve_id: true
  project: true
  affected_versions: true
  patched_versions: true
  severity: true
  cvss: true
  cwe: true
  advisory_url: true
  technical_analysis: true
  root_cause: true
  impact: true
  remediation: true
research:
  project: "Example Project"
  component: "HTTP router"
  affected_versions:
    - "2.3.0"
    - "2.3.4"
  patched_versions:
    - "2.4.0"
  severity: High
  cvss: 7.4
  cvss_version: "3.1"
  cwe: CWE-79
  vulnerability_type: "Reflected cross-site scripting"
  timeline:
    - date: 2026-01-10
      event: "Reported to the maintainers."
    - date: 2026-02-01
      event: "Fix released in 2.4.0."
    - date: 2026-02-15
      event: "Advisory published."
```

`research.severity` must be one of `Critical`, `High`, `Medium`, `Low`, `None`.
`research.cvss` must be between 0 and 10. `research.cvss_version` must be `3.0`,
`3.1` or `4.0`. `research.cwe` must match `CWE-<number>`.

## Required sections

All four must be present **and** marked visible:

- `technical_analysis`
- `root_cause`
- `impact`
- `remediation`

Recommended but optional: `overview`, `attack_prerequisites`, `attack_scenario`,
`poc`, `references`. A `poc` section should contain only a minimal, safe
reproduction that is approved for release; otherwise leave it hidden.

## Layout

CVE articles use `layout: cve`, which the exporter sets automatically. The page
renders a fact panel above the article with:

- CVE identifier and severity badge
- CVSS score and version
- CWE and vulnerability type
- Affected project and component
- Affected and patched versions
- Official advisory link
- Disclosure timeline

Each item respects its `visibility` flag. Missing fields are omitted rather than
rendered empty.

## Writing guidance

- State facts, not marketing. Do not inflate severity or impact.
- Describe the root cause precisely enough that defenders can find similar bugs.
- Separate confirmed behaviour from inference.
- Explain prerequisites and limits: authentication, configuration, user
  interaction, network position.
- Link to the official CVE record and vendor advisory.
- Credit reporters, maintainers and coordinators where appropriate.
- Keep exploit details proportionate. Remove payloads that would endanger users
  who cannot patch yet.

## Publication checklist

1. `disclosure.cve_id` is assigned and matches `^CVE-\d{4}-\d{4,}$`.
2. `disclosure.published: true` and the advisory URL resolves.
3. All required `research` fields are accurate and visible.
4. `technical_analysis`, `root_cause`, `impact`, `remediation` are visible.
5. `publication.status: published`, `locked: false`, `approved: true`, with
   `approved_by` and `approved_at`.
6. `python3 scripts/validate_articles.py` passes.
7. The dry-run export shows the expected CVE page and no hidden fields.
