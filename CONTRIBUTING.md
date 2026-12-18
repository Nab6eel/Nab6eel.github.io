# Contributing

This repository is the **public output** of a private research workflow. Most
article content is generated from approved sources and should not be edited here
directly: the next publication run will overwrite generated posts.

## Welcome contributions

- Fixes to site code, layouts, styles, accessibility and performance.
- Documentation corrections.
- Broken links, typos and rendering bugs in published articles.
- Security reports for the website itself (see [docs/SECURITY.md](docs/SECURITY.md)).

## Not accepted

- Unpublished vulnerability details, exploit code or proof-of-concept material.
- Confidential maintainer communication or embargoed advisory content.
- CVE identifiers that are not officially assigned, or claims of CVE ownership.
- Changes that add analytics, trackers or third-party services without discussion.
- Edits to `_posts/` or `_data/publication_manifest.json` that were not produced by
  the private publishing workflow.

If you believe a published article is inaccurate, open an issue describing the
problem without including sensitive exploitation details.

## Pull requests

1. Open an issue for non-trivial changes.
2. Keep the change focused and consistent with the existing Chirpy structure.
3. Run `bundle exec jekyll build` locally.
4. Do not commit `_site/`, `vendor/` or editor files.
5. Describe what changed and how you verified it.

## Disclosure policy

Do not open a public issue for a vulnerability in a third-party product. Report it
to the vendor or coordinator first. The site only publishes material that is
approved for public disclosure.
