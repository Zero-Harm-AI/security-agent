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
| Outdated add-ons | Plugins and themes compared with the latest release on wordpress.org (`cms_data`), or nuclei-templates' list for plugins | Modules and themes compared with drupal.org's release history (`cms_data`), including releases marked Insecure, security updates and unsupported branches | No data |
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
full list needs the site owner.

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
`vuln_scan.cms_severities` (empty, the default: the same as `severities`) or
with a tag in `exclude_tags` (nuclei would skip them anyway, and stops with an
error when none are left). When every template for
the add-ons found is filtered out, the report says `CMS scan not run: the N
nuclei template(s) for the add-ons found are outside severities ...` and lists
them with their severity in `skipped_templates`. Many plugin templates are
medium or low, so add those severities to `cms_severities` to run them. Only
the few templates for the add-ons found run, so this does not make the CVE
scan longer. Templates excluded by tag (for example `intrusive` file uploads)
stay excluded.

The picked templates are copied to a temporary folder and nuclei runs them
the same way as the CVE scan: through the scoped proxy, offline, at the
engagement's rate, with `methods`, `cms_severities`, `exclude_tags`,
`max_requests` and `timeout_seconds` from `vuln_scan`. It is high impact (step
`nuclei_cms_scan`, which can be pre-approved in `unattended_approvals`).
Findings are titled `nuclei <CVE or template id> [<severity>]: <name>`, and
the summary `CMS scan completed: ...` lists the templates in
`templates_run`.

Many WordPress plugin templates need a login (`authenticated` tag) or send
POST requests. Without credentials and with GET/HEAD only, those templates
cannot check the site; the summary's `refused_method` counts the POSTs.

### Weak passwords on the login

With `cms_login_guessing: true` (off by default), the check also tries to log
in. It is the one place the agent moves from reading the site to acting on it,
so it is gated hard and kept small:

- **All three CMSes.** WordPress `wp-login.php`, Drupal `/user/login` and
  Joomla `administrator/`. For Drupal and Joomla the login form is fetched
  first for the hidden token (`form_build_id`, Joomla's CSRF token) and the
  session cookie the POST needs. Success is a real login: WordPress's `302` to
  `wp-admin` / `wordpress_logged_in` cookie; a Drupal redirect away from the
  login form; a Joomla session that then loads the control panel (confirmed
  with one extra GET). Anything else is a failed attempt.
- **Which login names.** The names from the user listing above, plus any in
  `cms_login_usernames`. Joomla has no user enumeration, so there it works from
  `cms_login_usernames` or, if none are given, a default `admin` name. It never
  invents other accounts.
- **Below the lockout threshold.** It sends at most
  `cms_login_lockout_threshold - 1` passwords per user (and never more than 20),
  from `cms_login_wordlist` (a short common-password list), waiting
  `cms_login_attempt_interval_seconds` between attempts. It stops at the first
  password that works for a user, and a `429` (or `Retry-After`) stops the
  whole site, because that usually means a per-IP limit.
- **The password is not stored.** A finding records the user name and the
  wordlist position (`wordlist_index`), not the password itself.

It is high impact (step `cms_login_guessing`, which can be pre-approved in
`unattended_approvals`), and because a real login attempt can lock an account,
it needs **both** `permissions.active_scanning` and
`permissions.destructive_checks`.

### Release data for themes and Drupal modules

`vuln_scan.cms_data` points to a folder written by:

```sh
security-agent --update-cms-data tools/cms-data
security-agent --update-cms-data tools/cms-data --from-report evidence/report.json
```

The first form downloads the latest release of the ~1,000 most popular
WordPress plugins and ~250 most popular themes from `api.wordpress.org`. With
`--from-report` it also looks up each add-on the CMS check saw in that report:
WordPress plugins and themes by name on `api.wordpress.org`, and Drupal
modules and themes in drupal.org's release history
(`updates.drupal.org/release-history/<name>/current`). Only add-on names are
sent, never site addresses. Earlier data in the folder is kept, so updates
add up. The run itself stays offline and reads only the folder.

Drupal's release history marks releases `Insecure` and `Security update`, and
lists the supported branches. An installed version that is marked insecure,
has a later security update, or is in an unsupported branch gets a high
severity finding; one that is only behind the latest release gets a low one.
WordPress has no such marks, so an older plugin or theme is only "behind the
latest release".

Add-ons with no data are listed in the site finding's `no_release_data`, with
the `--from-report` command to fetch them. Paid and custom add-ons are not on
wordpress.org or drupal.org and stay without data. Data older than 30 days is
flagged in `cms_data_note`.

## Approval

| Step | Approval |
| --- | --- |
| Start page GET (detection) | `active_scanning` |
| Checks on CMS sites | `active_scanning`, asked once for all CMS sites after detection |
| nuclei for the add-ons found | High impact, step `nuclei_cms_scan` |
| Weak-password check (WordPress, Drupal, Joomla) | High impact, step `cms_login_guessing`; needs `active_scanning` **and** `destructive_checks` |

## Configuration

```yaml
vuln_scan:
  enabled: true
  templates: "tools/nuclei-templates"   # needed for cms_probe_plugins and cms_nuclei
  cve_data: "tools/cve-data"            # optional: CVEs for the core version
  cms_check: true
  cms_probe_plugins: true   # readme.txt of the popular WordPress plugins
  cms_nuclei: true          # nuclei templates for the add-ons found (high impact)
  cms_severities: [critical, high, medium, low]   # empty: the same as severities
  cms_max_requests: 400     # the CMS check's own requests per site
  cms_data: "tools/cms-data"  # optional: --update-cms-data, outdated themes and Drupal modules
  nuclei: true              # the CVE scan; can be off while cms_check is on
  # Weak-password check (WordPress, Drupal, Joomla), off by default. Needs
  # permissions active_scanning AND destructive_checks:
  cms_login_guessing: false
  cms_login_lockout_threshold: 5          # at most threshold-1 passwords per user
  cms_login_attempt_interval_seconds: 2
  # cms_login_wordlist: ["password", "123456", "admin", "Password1"]
  # cms_login_usernames: ["admin"]        # extra names; Joomla has no enumeration
```

The CVE data needs a fresh `--update-cve-data` after upgrading, because
WordPress, Drupal and Joomla were added to its product list. Until then the
report says `no CVE data for WordPress (run --update-cve-data)`.

## What you get

For each CMS site:

- `WordPress site found: WordPress 6.4.2, 3 add-on(s) seen on <url>`: how it
  was detected, the core version and where it came from, and each add-on with
  its version, latest release and where that came from. It is a run summary
  (`"summary": true`), so tools comparing reports should skip it.
- `WordPress 6.4.2: N known CVE(s) for this core version` (`OWASP-A03`).
- One finding per outdated add-on, for example `WordPress plugin
  contact-form-7 5.8 is behind the latest release on <url>` (low), or `Drupal
  module token 8.x-1.11 is marked insecure by drupal.org on <url>` (high,
  also `has a security update (...)` and `is in a branch drupal.org no
  longer supports`). All `OWASP-A03`.
- One finding per exposed page, for example `WordPress XML-RPC is enabled
  (/xmlrpc.php)` (`OWASP-A02`, login pages `OWASP-A07`), with a severity and
  advice in the evidence.
- `WordPress user names can be listed (...)`: up to 10 names (`OWASP-A07`).
- From nuclei: one finding per template and host, plus the `CMS scan
  completed` summary.
- From the weak-password check (when on): `<CMS> weak-password login
  succeeded for user <name> on <url>` (confirmed, `OWASP-A07`), with the
  `wordlist_index` and the number of attempts, plus a `weak-password login
  check completed: N user(s) tried, M weak` run summary. When the login form
  cannot be read, an inconclusive `weak-password login check not run` note.

All but the weak-password successes are leads: confirm them before reporting.
A successful login is confirmed.

## Limits

- Only WordPress, Drupal and Joomla. Other CMSs (TYPO3, Magento, Ghost, ...)
  are not detected.
- A CMS behind a page that hides its traces (a headless front end, a heavy
  cache that rewrites asset paths) may not be detected.
- Joomla extensions are listed without versions and not marked outdated.
  Joomla has no public versioned release data: the Vulnerable Extensions List
  (`extensions.joomla.org`, `com_vel`) has free-text titles only, with no
  extension element names or fixed versions, so it cannot be matched
  reliably. The site finding says so in `joomla_note`.
- WordPress has no "insecure" marks, so outdated plugins and themes are low
  severity leads; nuclei templates and the CVE data give the known flaws.
- Few nuclei templates exist for Drupal modules; Drupal core flaws come from
  the core version check and from the CVE scan.
- Joomla user listing is not checked: Joomla has no standard way to list
  users without a login.
- No logged-in checks: plugins visible only to logged-in users, and nuclei
  templates that need credentials, are out of reach. The agent tests only
  from the outside. The weak-password check stays outside-in too: it only
  *tries* to log in with common passwords, and reports which user names have
  one; it does nothing once logged in.
- The weak-password check needs a login form it can read. If the form's token
  (`form_build_id` on Drupal, the CSRF token on Joomla) is not in the page, it
  records an inconclusive note and tries nothing. Joomla has no user
  enumeration, so there it only tries `cms_login_usernames` or a default
  `admin` name.
- WPScan was not adopted: its vulnerability data comes from an online API
  that needs a token, and its license (WPScan Public Source License) needs a
  paid license for commercial use, such as building it into a product or
  service. The checks here use only local data (nuclei-templates, NVD and the
  `cms_data` folder).
