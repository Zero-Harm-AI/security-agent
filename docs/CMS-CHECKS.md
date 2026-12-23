# CMS checks: WordPress, Drupal and Joomla

Many websites run on a content management system (CMS). Hosting companies
usually keep the CMS core up to date, but plugins (WordPress), modules
(Drupal) and extensions (Joomla) are often left to the site owner, and that is
where most new flaws are found. The CMS check looks at these sites from the
outside, as an attacker would. This is roadmap item E2
([`AI-SECURITY-ROADMAP.md`](AI-SECURITY-ROADMAP.md#phase-e--main-gaps)).

It is part of the `vulnscan` phase ([`CVE-SCAN.md`](CVE-SCAN.md)) and checks
the same web services (start URLs, APIs, discovered http/https services,
`vuln_scan.urls`). Turn it on with `vuln_scan.cms_check: true`.

## Only sites that run a CMS

The check starts with one GET of each web service's start page. It follows at
most two redirects, and only on the same origin. A site counts as a CMS site
when:

- the page or its headers name the CMS (`<meta name="generator">`,
  `X-Generator`, `X-Drupal-Cache`, WordPress's `api.w.org` link), or
- at least two of its usual paths appear in the page (`/wp-content/`,
  `/wp-includes/`, `/sites/default/files/`, `drupalSettings`,
  `/media/system/js/` and similar).

Every other site gets no further request. When no site runs a CMS, the report
has one finding saying so, and nuclei does not run for the CMS check.

## What is checked on a CMS site

All requests are GETs. They go to the site's pinned address at the engagement's
rate, and stop at `cms_max_requests` per site (default 400) or when the time
window closes. A site that was stopped is marked `(partial)`.

| Check | WordPress | Drupal | Joomla |
| --- | --- | --- | --- |
| Core version | Generator tag, `/feed/`, the `wp-emoji` script version | `core/CHANGELOG.txt`, `CHANGELOG.txt`; otherwise only the major version from the generator tag | `administrator/manifests/files/joomla.xml`, language manifests |
| Known CVEs for the core version | Matched against the local NVD data in `cve_data` (`--update-cve-data`), when it is set | Same | Same |
| Add-ons seen | Plugins and themes in the page's `/wp-content/...` paths. Versions from each plugin's `readme.txt` and each theme's `style.css` | Modules and themes under `/modules/` and `/themes/` (not core). Versions from `<name>.info.yml` | Components (`com_*`), modules (`mod_*`) and templates. No versions |
| Popular plugins not in the page | `readme.txt` of the ~240 popular plugins nuclei-templates lists (`cms_probe_plugins`) | No | No |
| Outdated add-ons | Installed version compared with the latest release recorded in nuclei-templates | No data | No data |
| Exposed pages | `wp-login.php`, XML-RPC, `readme.html`, an unfinished installer, `debug.log`, `wp-config.php` backups, uploads folder listing | Login, open registration, an unfinished installer, `CHANGELOG.txt`, `settings.php` backup, files folder listing | Administrator login, `installation/` folder, `joomla.xml`, `configuration.php` backups, images folder listing |
| User names that can be listed | REST API `/wp-json/wp/v2/users` (or `/?rest_route=/wp/v2/users` with plain permalinks), `/?author=1..3` redirects or author archive pages | JSON:API `/jsonapi/user/user`, `/user/1` profile page | Not checked (no standard way without a login) |
| nuclei templates for the add-ons found | Yes | Yes (few exist) | Yes |

Page bodies are only matched, never stored. A configuration backup is reported
as "public" without its contents, so the database password does not end up in
the report.

### Plugins seen, not all plugins

From outside, only add-ons that leave a public trace can be seen: an asset in
the page, or a `readme.txt` at the usual path. A plugin that adds no CSS or
JavaScript to public pages and is not on the popular list stays hidden. The
report therefore says "add-ons seen", and each site's finding notes that a
full list needs an admin login or the site owner.

The `readme.txt` "Stable tag" is the plugin's own claim of its version. It
almost always matches the installed version, but a site owner can edit or
delete it.

### nuclei for the add-ons found

With `cms_nuclei: true` (default) and nuclei templates in `templates`, the
check picks the templates written for the add-ons it found. A template is
picked when it is tagged with the CMS (`wordpress`, `drupal`, `joomla`) and
either requests the add-on's own path (`/wp-content/plugins/<name>/`,
`option=com_<name>`, ...) or carries the add-on's name as a tag. Version
detection templates (`http/technologies/`) and templates that read payload
files from the templates folder are left out, and so are templates outside
`vuln_scan.severities` or with a tag in `exclude_tags` (nuclei would skip them
anyway, and stops with an error when none are left). When every template for
the add-ons found is filtered out, the report says `CMS scan not run: the N
nuclei template(s) for the add-ons found are outside severities ...` and lists
them with their severity in `skipped_templates`. Many plugin templates are
medium or low, so add those severities to run them.

The picked templates are copied to a temporary folder and nuclei runs them
the same way as the CVE scan: through the scoped proxy, offline, at the
engagement's rate, with `methods`, `severities`, `exclude_tags`,
`max_requests` and `timeout_seconds` from `vuln_scan`. It is high impact (step
`nuclei_cms_scan`, which can be pre-approved in `unattended_approvals`).
Findings are titled `nuclei <CVE or template id> [<severity>]: <name>`, and
the summary `CMS scan completed: ...` lists the templates in
`templates_run`.

Many WordPress plugin templates need a login (`authenticated` tag) or send
POST requests. Without credentials and with GET/HEAD only, those templates
cannot check the site; the summary's `refused_method` counts the POSTs.

## Approval

| Step | Approval |
| --- | --- |
| Start page GET (detection) | `active_scanning` |
| Checks on CMS sites | `active_scanning`, asked once for all CMS sites after detection |
| nuclei for the add-ons found | High impact, step `nuclei_cms_scan` |

## Configuration

```yaml
vuln_scan:
  enabled: true
  templates: "tools/nuclei-templates"   # needed for cms_probe_plugins and cms_nuclei
  cve_data: "tools/cve-data"            # optional: CVEs for the core version
  cms_check: true
  cms_probe_plugins: true   # readme.txt of the popular WordPress plugins
  cms_nuclei: true          # nuclei templates for the add-ons found (high impact)
  cms_max_requests: 400     # the CMS check's own requests per site
  nuclei: true              # the CVE scan; can be off while cms_check is on
```

The CVE data needs a fresh `--update-cve-data` after upgrading, because
WordPress, Drupal and Joomla were added to its product list. Until then the
report says `no CVE data for WordPress (run --update-cve-data)`.

## What you get

For each CMS site:

- `WordPress site found: WordPress 6.4.2, 3 add-on(s) seen on <url>`: how it
  was detected, the core version and where it came from, and each add-on seen
  with its version, latest release and `outdated`.
- `WordPress 6.4.2: N known CVE(s) for this core version` (`OWASP-A03`).
- `WordPress N add-on(s) seen are behind the latest release` (`OWASP-A03`).
- One finding per exposed page, for example `WordPress XML-RPC is enabled
  (/xmlrpc.php)` (`OWASP-A02`, login pages `OWASP-A07`), with a severity and
  advice in the evidence.
- `WordPress user names can be listed (...)`: up to 10 names (`OWASP-A07`).
- From nuclei: one finding per template and host, plus the `CMS scan
  completed` summary.

All are leads: confirm them before reporting.

## Limits

- Only WordPress, Drupal and Joomla. Other CMSs (TYPO3, Magento, Ghost, ...)
  are not detected.
- A CMS behind a page that hides its traces (a headless front end, a heavy
  cache that rewrites asset paths) may not be detected.
- Outdated checks need the latest release, which only nuclei-templates'
  WordPress plugin list provides. Drupal modules, Joomla extensions and
  WordPress themes are listed with their versions but not marked outdated.
- Few nuclei templates exist for Drupal modules; Drupal core flaws come from
  the core version check and from the CVE scan.
- Joomla user listing is not checked.
- No logged-in checks: plugins visible only to logged-in users, and templates
  that need credentials, are out of reach.
- WPScan was not adopted: its vulnerability data comes from an online API
  that needs a token, and its license (WPScan Public Source License) needs a
  paid license for commercial use, such as building it into a product or
  service. The checks here use only local data (nuclei-templates and NVD).
