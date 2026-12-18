# Security policy

## Scope

This policy covers the **website and its build/publishing tooling**. It does not
cover vulnerabilities in third-party products discussed in articles; report those
to the vendor or coordinator.

## Reporting a website issue

Use GitHub's private vulnerability reporting for this repository. Do not open a public issue for:

- a way to make the site publish confidential data,
- a bypass of the disclosure gates,
- a supply-chain or workflow injection issue,
- exposed credentials or tokens,
- stored XSS in generated pages.

Include the affected URL or file, reproduction steps, impact and any suggested
fix. Do not include real unpublished vulnerability research or third-party data.

## Confidentiality model

- Unpublished research is stored only in a separate private repository.
- Public articles are rebuilt from an explicit field and section allowlist.
- Unknown metadata fails validation; missing visibility defaults to hidden.
- A lock, missing approval, non-published status or invalid CVE assignment stops
  export.
- Hidden fields are removed before files are written, not hidden with CSS.
- Only declared attachments are copied; symlinks and path traversal are rejected.
- The publish workflow runs tests, validation, a dry run and a marker scan before
  pushing. It has read-only permissions in the private repository and uses a
  narrowly scoped token to write to the public repository.
- The public Pages workflow repeats a marker scan before deployment.

## What is intentionally public

- Article text and metadata that passed the gates.
- The publication manifest (file hashes, slugs, categories, dates).
- Site source code and documentation.

The manifest does not contain confidential titles, project names, versions or
PoC data.

## Static-site limitations

GitHub Pages serves static files and does not allow custom response headers from
this repository. As a result:

- There is no server-side authentication or access control.
- `Content-Security-Policy`, `X-Frame-Options` and similar headers cannot be set
  here; configure them at a proxy/CDN if the site moves.
- Search is client-side and downloads a JSON index of **published** content only.
- Once content is deployed or cached, it cannot be reliably recalled. Removing it
  from the repository does not remove copies held elsewhere.

These limitations are why publication is gated before deployment and why
unpublished material never enters this repository.

## Secrets

- No tokens, API keys or credentials belong in this repository.
- The publish token is stored as an Actions secret in the private repository and
  scoped to this repository's contents.
- The `publication` environment should require reviewer approval.
- If a secret is exposed, revoke it immediately; removing the commit is not
  sufficient.

## Dependencies

- Ruby gems are declared in `Gemfile` and locked in `Gemfile.lock`.
- GitHub Actions use pinned major versions. Review and update them periodically.
- Python dependencies for the private pipeline are pinned in its
  `requirements.txt`.

## Supported versions

This is a continuously deployed static site. Only the current `main` branch is
supported. Fixes are deployed through the normal Pages workflow.
