# Publishing guide

Publication is a manual, gated export from the private repository to this one.
There is no automatic sync and no direct deployment from private infrastructure.

## Prerequisites

- Write access to the private repository.
- A fine-grained GitHub token with **contents: write** on this public repository,
  stored as `PUBLIC_REPO_TOKEN` in the private repository's Actions secrets.
- A protected GitHub environment named `publication` with required reviewers.
- Python 3.12+ and `pip install -r requirements.txt` for local runs.

The workflow never uses the token in pull requests from forks and never uploads
private files as artifacts.

## Prepare an article

1. Copy the appropriate template from `templates/`.
2. Complete the metadata and marked sections.
3. Keep `status: draft`, `locked: true`, `approved: false` while writing.
4. Run validation locally:

   ```bash
   python3 scripts/validate_articles.py --list-eligible
   ```

5. When disclosure is authorized, record the decision:

   ```yaml
   publication:
     status: published
     locked: false
     approved: true
     approved_by: "Nab6eel"
     approved_at: 2026-12-15
   ```

6. Set `visibility: true` only for fields approved for release. For CVEs, set
   `disclosure.cve_id`, `disclosure.published: true` and the advisory URL.

## Preview the public output

Always export to a scratch checkout or a temporary directory first:

```bash
python3 scripts/publish_articles.py \
  --out /tmp/public-preview \
  --article websocket-origin-validation \
  --dry-run
```

The dry run prints files that would be written, attachments, deletions and
withheld sections. It writes nothing. To inspect the actual sanitized Markdown,
run the same command without `--dry-run` against a scratch copy of the public
repository, then build it.

## Publish through GitHub Actions

1. Open the private repository's **Actions → Publish approved articles**.
2. Choose `mode: dry-run` first. Confirm the selected article list and file plan.
3. Re-run with `mode: publish`. The `publication` environment approval is required.
4. The workflow:
   - runs the full test suite,
   - validates all articles,
   - exports into a fresh checkout of the public repository,
   - scans generated files for confidential markers,
   - commits only `_posts`, `assets` and `_data`,
   - pushes to `main` if the diff is non-empty.
5. The public repository's **Pages** workflow builds and deploys the site.

To publish a single article, set the `article` input to its slug. Other published
files are kept. Without an input, the exporter reconciles the whole public set and
removes stale generated posts whose hashes still match the manifest.

## Manifest

`_data/publication_manifest.json` records the SHA-256 of every generated post and
attachment, plus slug, category and date. It is the only record of what the
pipeline owns. Do not hand-edit generated posts or the manifest.

Stale-file deletion is hash-guarded: if a generated file was modified after
publication, the exporter refuses to delete it and exits non-zero. Resolve the
difference manually before retrying.

## Update an article

1. Edit the private source.
2. Update `updated` and re-run validation.
3. Export again with the same slug.
4. Confirm the public diff contains only intended changes.
5. Commit/push through the workflow.

## Unpublish or archive

- **Archive:** set `publication.status: archived` (optionally keep
  `locked: true`). Run a full export without `--article`. The generated post is
  removed if its hash matches the manifest.
- **Withdraw immediately:** set `locked: true` and `status: restricted`, then run
  a full export to remove the public file. If the content is sensitive, also
  purge it from Git history and caches.
- **Replace with a summary:** archive the private source and publish a sanitized
  Research or Security article instead.

Unpublishing removes the generated Markdown but not copies already cached or
indexed by third parties.

## Failure handling

The workflow never publishes when validation, tests, leak scanning or the dry run
fails. Common failures:

| Symptom | Cause | Fix |
| --- | --- | --- |
| `unknown front-matter keys` | Typo or unsupported field | Remove or rename the key |
| `category does not match directory` | Wrong folder | Move the file or fix `categories` |
| `article is locked` | `locked` not `false` | Confirm disclosure, then unlock |
| `approved is not true` | Missing explicit approval | Record approval fields |
| `CVE articles require...` | Incomplete CVE data | Complete `disclosure`/`research`/visibility |
| `references unapproved asset` | Undeclared image | Add it to `publication.attachments` |
| `refusing to delete modified...` | Hand-edited public file | Reconcile with the private source |
| `validation failed; nothing was published` | Any validation error | Fix all reported errors |

## Never

- Copy a private file into this repository by hand.
- Publish directly from the private repository to Pages.
- Store the public token in the public repository.
- Use a wildcard copy of private articles or attachments.
- Disable tests or the dry run to "save time".
