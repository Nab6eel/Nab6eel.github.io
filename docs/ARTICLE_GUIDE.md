# Article guide

Articles are written as Markdown in the **private** repository and exported to
`_posts/` here only after approval. This guide describes the authoring format. It
does not grant publication permission.

## Choose a section

| Category | Private directory | Use for |
| --- | --- | --- |
| `Security` | `articles/security/` | Public vulnerability analysis, advisories, security architecture |
| `Development` | `articles/development/` | Languages, frameworks, tooling, engineering practice |
| `POC` | `articles/pocs/` | Proofs of concept; set `related_cve` to link a published CVE |
| `CVE` | `articles/cves/` | Vulnerabilities you discovered and that have an assigned CVE |
| `Research` | `articles/research/` | Investigations, experiments, hypotheses and lessons |
| `Walkthroughs` | `articles/walkthroughs/` | CTF and machine walkthroughs |
| `Tools` | `articles/tools/` | Personal projects and third-party tool documentation (listed under `/development/`) |

The category in front matter must match the directory. A `Security` article in
`articles/cves/` is rejected.

## Create an article

1. Copy the matching template from `templates/`:
   `security.md`, `development.md`, `cve.md`, `research.md`, `note.md`, `tool.md`.
2. Save it under the matching `articles/<section>/` directory with a descriptive
   filename, for example `articles/security/websocket-origin-validation.md`.
3. Fill in the front matter. Leave `status: draft`, `locked: true` and
   `approved: false` until the article is ready for review.
4. Write the body using marked sections (see below).
5. Run `python3 scripts/validate_articles.py` in the private repository.

## Front matter

```yaml
---
title: "WebSocket origin validation in practice"
description: "One sentence used in listings, search, SEO and RSS."
date: 2026-12-15
updated: 2026-12-18
slug: websocket-origin-validation
categories:
  - Security
tags:
  - WebSocket
  - Security Architecture
author: Nab6eel
---
```

Rules enforced by the validator:

- `title` ≤ 200 characters; `description` ≤ 400 characters. No HTML.
- `date` and `updated` are ISO dates; `updated` cannot precede `date`.
- `slug` is lowercase words separated by hyphens and must be unique.
- Exactly one category, matching the directory.
- At most 10 tags, each ≤ 50 characters.
- Unknown top-level keys are rejected.

## Body sections

The body must consist only of explicitly marked sections:

```markdown
<!-- section: overview -->
## Overview

Published text.
<!-- /section -->
```

Unmarked text, unbalanced markers, duplicate sections, HTML comments inside a
section and empty sections are rejected. This prevents unclassified text from
being exported by accident.

### Public sections

These are exported whenever the article passes the publication gates:

`overview`, `summary`, `introduction`, `background`, `context`, `design`,
`architecture`, `methodology`, `details`, `usage`, `installation`,
`configuration`, `commands`, `examples`, `example`, `checklist`, `lessons`,
`troubleshooting`, `notes`, `conclusion`

### Sensitive sections

These are exported only when the matching flag in `visibility` is `true`:

`technical_analysis`, `root_cause`, `attack_prerequisites`, `attack_scenario`,
`poc`, `impact`, `remediation`, `references`

Missing flags default to hidden. A field marked visible still needs publication
approval; visibility alone never authorizes release.

## Markdown and safety

- Standard Markdown is supported: headings, lists, tables, blockquotes, links,
  images, fenced code and inline code.
- Raw HTML and Liquid (`{{`, `{%`) are rejected outside code fences.
- Syntax highlighting works with fenced code blocks; the language is optional.
- Mermaid diagrams require `mermaid: true` in front matter and a fenced
  `mermaid` block on a page that loads the Mermaid assets.
- Prompts use Chirpy syntax, for example `{: .prompt-info }` after a blockquote.
- Do not paste private maintainer emails, unredacted tokens, internal hostnames,
  customer data or exploit material that is not approved for disclosure.

## Images and attachments

Images must live under `attachments/` in the private repository and be declared
explicitly:

```yaml
publication:
  attachments:
    - attachments/websocket-origin/diagram.png
```

Reference the exported path in the body:

```markdown
![Origin checks](/assets/img/posts/websocket-origin-validation/diagram.png)
```

Only `png`, `jpg`, `jpeg`, `webp` and `gif` are accepted, up to 5 MB each. The
validator rejects undeclared references, duplicate names, symlinks and paths that
escape the attachments directory. Never link to `attachments/` directly.
The `icon` field accepts either a Font Awesome class (for example `fas fa-bug`)
or an exported attachment path under `/assets/img/posts/<slug>/`; an icon path
is rendered as the card and detail-page logo image.

## Updates

Edit the private source, bump `updated`, re-run validation and publish again.
The exporter replaces the generated file and records a new hash in the manifest.
Do not edit generated files in `_posts/`; they will be overwritten.

## Related articles and references

Chirpy does not provide automatic related posts. Link related articles manually
in the prose or a public/sensitive `references` section. Keep reference URLs
`https://` and point to vendor advisories, CVE records or primary sources.
