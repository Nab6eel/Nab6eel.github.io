# Local development

## Requirements

- Ruby 3.3 or newer (the deployment workflow uses 3.4)
- Bundler 2.5+
- Git

Node.js is not required for normal site builds.

## Install

```bash
git clone <your-repository-url> research-library
cd research-library
bundle install
```

If system gems are not writable, install into the repository:

```bash
bundle config set --local path vendor/bundle
bundle install
```

`vendor/` is ignored by Git.

## Run locally

```bash
bundle exec jekyll serve
```

Open <http://127.0.0.1:4000/>. Jekyll watches for changes and
rebuilds automatically. Use `--livereload` for browser refresh.

The site is configured with `baseurl: ""`, so it is served at the domain root.

## Build

```bash
JEKYLL_ENV=production bundle exec jekyll build
```

The output is written to `_site/`.

```bash
JEKYLL_ENV=production bundle exec jekyll build
bundle exec htmlproofer _site --disable-external
```

HTML Proofer checks internal links and images. External URLs are disabled in CI to
avoid flaky network failures; check them manually when adding references.

## Tests

Site-side checks:

```bash
bundle exec jekyll build
grep -rIl -E 'PRIVATE-CANARY|<!-- section:' _site && exit 1 || true
```

The disclosure pipeline, export sanitization and leak tests live in the private
repository:

```bash
python3 -m unittest discover -s tests
python3 scripts/validate_articles.py --list-eligible
```

## Common issues

**`Could not find gem 'jekyll-theme-chirpy'`**
Run `bundle install`. If Bundler is using a different Ruby, check `ruby -v` and
`bundle -v`.

**Permission denied writing gems**
Use the local path configuration shown above.

**Styles are missing or stale**
Clear the Sass cache: `bundle exec jekyll clean` then rebuild.

**Links 404 locally**
The site is served at the domain root.

**A page shows an old title or navigation label**
Restart `jekyll serve`; `_config.yml` and `_data` changes are not always picked up
by incremental builds.

**HTML Proofer fails on an internal link**
Build into `_site/` as shown above, and confirm the target page
exists in `_tabs/` or `_posts/`.

## Editing the design

- `assets/css/jekyll-theme-chirpy.scss` is the theme entry point plus the custom
  presentation layer.
- `_layouts/home.html` controls the homepage sections.
- `_includes/article-card.html`, `category-index.html`, `cve-facts.html` and
  `home-latest.html` render reusable components.
- `_data/home.yml` holds homepage copy and focus areas.

Keep custom CSS scoped and use existing Chirpy variables where possible. Do not
edit files inside `vendor/`; they are overwritten by Bundler.
