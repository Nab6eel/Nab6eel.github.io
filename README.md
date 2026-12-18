# Independent Security Research Library

A static technical publication by **Nab6eel**, built on the official
[Chirpy Jekyll Starter](https://github.com/cotes2020/chirpy-starter).

The library covers independent security research, vulnerability analysis,
published CVEs, software development, technical experiments, reference notes and
tools. It is designed to be maintained with Markdown and GitHub, with no backend,
database or paid service.

## Content model

| Section | URL | Purpose |
| --- | --- | --- |
| Security | `/security/` | Public vulnerability analysis and security engineering |
| Development | `/development/` | Software engineering and development practice |
| POCs | `/pocs/` | Proofs of concept linked to CVEs and security articles |
| Published CVEs | `/cves/` | Officially assigned, disclosed vulnerabilities |
| Research | `/research/` | Investigations, experiments and lessons learned |
| Walkthroughs | `/walkthroughs/` | CTF and machine walkthroughs |
| Tools & Resources | `/tools/` | Personal and third-party tool documentation |

No posts are published yet. Approved articles are exported into `_posts/` from
the private repository by the publishing pipeline; manually added posts are
removed on the next publish.

## Publishing model

The public repository contains only sanitized, approved content. Writing happens
in a separate **private repository**, which holds drafts, confidential project
names, affected versions, proof-of-concept material and disclosure notes.

Publication is a deliberate, multi-gate action:

1. `publication.status` must be `published`.
2. `publication.locked` must be explicitly `false`.
3. `publication.approved` must be `true`, with `approved_by` and `approved_at`.
4. Field-level `visibility` must approve every exported sensitive field.
5. CVE articles additionally require a valid assigned CVE ID, an advisory URL,
   `disclosure.published: true` and the required visible sections.

A private export script rebuilds each public Markdown file from an explicit
allowlist. The original private file is never copied. Unknown metadata, malformed
values, symlinks, unapproved attachments and private paths are rejected. The
GitHub Actions workflow exports into the public repository only after tests,
validation and a dry run succeed; the public repository then deploys itself to
GitHub Pages.

See [docs/DISCLOSURE_WORKFLOW.md](docs/DISCLOSURE_WORKFLOW.md) and
[docs/PUBLISHING_GUIDE.md](docs/PUBLISHING_GUIDE.md).

## Local development

Requirements: Ruby 3.3+ (3.4 recommended) and Bundler.

```bash
bundle install
bundle exec jekyll serve
```

Open <http://127.0.0.1:4000/>. A production build is:

```bash
JEKYLL_ENV=production bundle exec jekyll build
```

See [docs/LOCAL_DEVELOPMENT.md](docs/LOCAL_DEVELOPMENT.md) for troubleshooting.

## Repository layout

```text
_config.yml              site identity, URL, pagination, theme mode
_data/home.yml           homepage copy and research focus
_data/publication_manifest.json   hashes of generated public files
_tabs/                   top navigation pages
_layouts/                Chirpy layouts plus the CVE layout
_includes/               homepage, article card, CVE facts, category index
_posts/                  generated public articles (do not hand-edit)
assets/css/              Chirpy theme entry point plus the presentation layer
assets/img/posts/        approved article images
docs/                    author and operator documentation
```

## Configuration

Edit `_config.yml` before deploying a fork:

- `url` and `baseurl` for your deployment (currently `url` is empty and
  `baseurl: ""` so the site is served at the domain root)
- `github.username`, `social.name`, `social.email` and social links
- `title`, `tagline`, `description`
- `theme_mode` is intentionally empty so the site defaults to dark while the
  light/dark toggle remains available.

Do not invent credentials, awards or CVE assignments in the About page or
homepage statistics. Statistics on the homepage count only posts present in the
public repository.

## Deployment

GitHub Pages is built and deployed by
`.github/workflows/pages-deploy.yml` using GitHub Actions. Set **Settings → Pages
→ Source** to **GitHub Actions**. The workflow builds the site, fails on
confidential markers, runs HTML Proofer and deploys the artifact.

Pull requests are built by `.github/workflows/ci.yml`.

## Documentation

- [Article guide](docs/ARTICLE_GUIDE.md)
- [CVE guide](docs/CVE_GUIDE.md)
- [Disclosure workflow](docs/DISCLOSURE_WORKFLOW.md)
- [Publishing guide](docs/PUBLISHING_GUIDE.md)
- [Local development](docs/LOCAL_DEVELOPMENT.md)
- [Security policy](docs/SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

Site code is published under the MIT License. Article text and research are
© Nab6eel unless stated otherwise.
