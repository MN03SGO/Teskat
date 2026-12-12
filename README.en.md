# Teskat

**English** · [Español](README.md)

**Local, verifiable security checks for Linux and for your own web services, with history and comparison.**

## What it is

Teskat is an open source CLI written in Python that:

- Passively inspects one authorized HTTP(S) URL: TLS, redirects, security headers, cookies and CORS.
- Reviews the security configuration of the local Linux machine, read-only: SSH, accounts, sudo, sysctl, network listeners, firewall, mounts, MAC, auditing, updates, cron, SUID/SGID files and world-writable directories.
- Gives every check a `pass`, `fail` or `unknown` result, with severity, confidence, evidence, remediation, a `verify` command and references.
- Stores audits in a local SQLite database and compares runs to find new, persistent, resolved or unknown findings.
- Produces text, JSON, JSONL, Markdown and SARIF, with thresholds and exit codes designed for scripts and CI.

Everything runs locally: there are no accounts, no telemetry and no external services. The web inspector only connects to the target you name.

## What it is not

- It is not a vulnerability scanner and does not replace a professional audit or human review.
- It does not exploit anything, brute-force, or send malicious payloads. `--crawl` only follows same-origin links with GET, within strict limits.
- It does not inspect other machines over SSH or through remote agents: `system` only reviews the machine it runs on.
- It has no web interface, accounts or cloud sync. The original prototype with a frontend and Supabase was removed (see the [CHANGELOG](CHANGELOG.md)).
- A `pass` means that particular check found no problem, not that the system is secure.

Use it only on systems you own or are explicitly authorized to test.

## Installation

Requirements: Linux, Python 3.11 or later, and `pip`. Some checks use system tools when they are available (`ss`, `sshd`, `ufw`, `nft`, `iptables`, `aa-status`, `getenforce`, `auditctl`, `apt`); when one is missing, the check is `unknown`.

```bash
git clone https://github.com/MN03SGO/Supa-builday.git
cd Supa-builday
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .            # usage
python -m pip install -e '.[dev]'     # development (pytest, ruff)
teskat --help
```

## Rename

Up to version 0.2.0 the project was called **CyberMirror**. From 0.3.0 on it is called Teskat. Its behaviour does not change, but the command, paths and environment variables do:

| Before | Now |
| --- | --- |
| `cybermirror` command | `teskat` command (`teskat` package) |
| `~/.config/cybermirror/` (`config.toml`, `suppressions.toml`, `scope.txt`) | `~/.config/teskat/` |
| `~/.local/share/cybermirror/cybermirror.db` | `~/.local/share/teskat/teskat.db` |
| `CYBERMIRROR_DB`, `_CONFIG`, `_SCOPE`, `_SUPPRESSIONS`, `_PROFILE`, `_FAIL_ON`, `_WALK_MAX_ENTRIES`, `_WALK_MAX_SECONDS` | `TESKAT_DB`, `TESKAT_CONFIG`, etc. |

To keep your history and configuration:

```bash
python -m pip uninstall cybermirror   # removes the old command
python -m pip install -e .            # or however you install it
teskat migrate --dry-run              # shows what would move, changes nothing
teskat migrate
```

`teskat migrate` moves the configuration, suppressions, scope and database to the new paths keeping each file's permissions (the database stays 0600), and creates the new directories as 0700. It never overwrites anything: if a destination already exists, or it finds a symbolic link or a pending SQLite journal, it changes nothing and says why. Files it does not recognise stay where they are. While only the old paths exist, every command prints a warning on stderr with the exact command. Migrate before your first scan with `teskat`: a scan creates a new, empty history, and the migration will not overwrite it.

Finding fingerprints do not depend on the product name, so the migrated history compares with new runs exactly as before. `CYBERMIRROR_*` variables are still read, with a deprecation warning, as long as the matching `TESKAT_*` one is not defined; they will be removed in a future version. Also update cron jobs, systemd units and scripts that call `cybermirror`. In SARIF the tool is now named `Teskat` and the partial fingerprint `teskat/v1` (same value as `cybermirror/v1`): GitHub code scanning treats it as a new tool, so old alerts have to be closed by hand.

## Quick start

```bash
# Web: one authorized URL (loopback needs no scope)
python3 -m http.server 8000 --bind 127.0.0.1 &
teskat scan http://127.0.0.1:8000 --label first
teskat scan http://127.0.0.1:8000 --label second
teskat scan https://app.example --scope ./scope.txt --follow-redirects --profile deep

# Local Linux system (without root, checks that need it are unknown)
teskat system
sudo .venv/bin/teskat system --profile deep --format md

# History and comparison
teskat history --target http://127.0.0.1:8000
teskat diff first second
teskat diff first second --all
teskat diff --format json --fail-on any

# Review a report saved with --output
teskat scan http://127.0.0.1:8000 --output report.json --no-save
teskat report report.json --severity medium --format sarif

# Accepted-risk suppressions
teskat suppress add --check-id sys.mount.tmp --subject /tmp --reason "Required by the desktop" --expires 2027-06-01
teskat suppress list

# Effective configuration and check catalog
teskat config show
teskat checks list --format md
```

`modules list` and `modules info NAME` describe the two built-in modules (`web_inspector` and `system_inspector`).

## Profiles

`--profile basic|standard|deep` (or `profile` in `config.toml`; the default is `standard`).

| Profile | `system` | `scan` |
| --- | --- | --- |
| `basic` | SSH, accounts, sudo, `/etc/passwd` and `/etc/shadow` permissions, SSH host keys, sysctl | Headers, cookies, CORS, TLS |
| `standard` | `basic` + listeners, firewall, cron, mounts, MAC, auditd, automatic updates, pending packages, and a walk of `/usr`, `/bin`, `/sbin`, `/lib*`, `/opt`, `/etc` | Same as `basic` |
| `deep` | `standard` + a walk of `/home`, `/tmp` and `/var/tmp` | Adds the TLS 1.0/1.1 probe and allows `--crawl` |

For `scan`, `--follow-redirects` follows up to 5 in-scope redirects and evaluates headers and cookies on the final response. When the starting URL is `http://` and the final one is an in-scope `https://` URL, the TLS checks also run against the final URL, and the evidence says so. Without it, a 3xx response leaves CSP, framing, Permissions-Policy and Cache-Control as `unknown` ("redirect response"). CSP, framing and Permissions-Policy are only evaluated on HTML responses. The redirect chain, the final URL and the crawl summary are reported as metadata, not as findings.

## Check catalog

Generated from `teskat checks list --format md` by `python scripts/gen_checks_doc.py`; do not edit it by hand. `<URL>`, `<HOST>` and `<PORT>` are replaced with the target in each result.

<!-- checks:start -->
| check_id | Module | Severity | Confidence | Root | Enabled by | Verify |
| --- | --- | --- | --- | --- | --- | --- |
| `web.http_unencrypted` | web_inspector | medium (varies: low, medium) | high | no | always | `curl -sI <URL>` |
| `web.http_response` | web_inspector | informational | medium | no | always | `curl -sI <URL>` |
| `web.http_to_https_redirect` | web_inspector | medium | high | no | HTTP URL with --follow-redirects | `curl -sIL --max-redirs 5 <URL>` |
| `web.strict_transport_security_missing` | web_inspector | medium | high | no | HTTPS response | `curl -sI <URL> \| grep -i strict-transport-security` |
| `web.content_security_policy_missing` | web_inspector | medium | high | no | HTML response | `curl -sI <URL> \| grep -i content-security-policy` |
| `web.permissions_policy_missing` | web_inspector | low | medium | no | HTML response | `curl -sI <URL> \| grep -i permissions-policy` |
| `web.referrer_policy_missing` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -i referrer-policy` |
| `web.x_content_type_options_missing` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -i x-content-type-options` |
| `web.framing_missing` | web_inspector | medium | high | no | HTML response | `curl -sI <URL> \| grep -iE 'x-frame-options\|content-security-policy'` |
| `web.cookies_insecure` | web_inspector | medium | high | no | always | `curl -sI <URL> \| grep -i set-cookie` |
| `web.cookies_cache_control` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -iE 'set-cookie\|cache-control'` |
| `web.cors_permissive` | web_inspector | high (varies: low, high) | high | no | always | `curl -sI <URL> \| grep -i access-control-allow` |
| `web.server_disclosure` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -iE '^(server\|x-powered-by):'` |
| `web.tls_invalid` | web_inspector | high | high | no | HTTPS URL or in-scope HTTPS final URL (--follow-redirects) | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_expiring` | web_inspector | low (varies: low, high) | high | no | HTTPS URL or in-scope HTTPS final URL (--follow-redirects) | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_version` | web_inspector | high | high | no | HTTPS URL or in-scope HTTPS final URL (--follow-redirects) | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_cipher` | web_inspector | medium | medium | no | HTTPS URL or in-scope HTTPS final URL (--follow-redirects) | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_legacy_protocols` | web_inspector | high | high | no | HTTPS URL or in-scope HTTPS final URL, with --profile deep | `openssl s_client -tls1_1 -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `sys.unsafe_permissions` | system_inspector | high | high | no | profiles: basic, standard, deep | `stat -c '%a %U:%G' /etc/passwd /etc/shadow` |
| `sys.ssh.permit_root_login` | system_inspector | high | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^permitrootlogin '` |
| `sys.ssh.password_authentication` | system_inspector | medium | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^passwordauthentication '` |
| `sys.ssh.empty_passwords` | system_inspector | high | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^permitemptypasswords '` |
| `sys.ssh.x11_forwarding` | system_inspector | low | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^x11forwarding '` |
| `sys.ssh.max_auth_tries` | system_inspector | low | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^maxauthtries '` |
| `sys.ssh.weak_algorithms` | system_inspector | high (varies: low, high) | high | yes | profiles: basic, standard, deep | `sshd -T \| grep -E '^(ciphers\|macs\|kexalgorithms) '` |
| `sys.ssh.directory_permissions` | system_inspector | medium | high | no | profiles: basic, standard, deep | `stat -c '%a %U:%G' /etc/ssh` |
| `sys.ssh.host_key_permissions` | system_inspector | high | high | no | profiles: basic, standard, deep | `stat -c '%a %U:%G' /etc/ssh/ssh_host_*_key` |
| `sys.files.cron_permissions` | system_inspector | high | high | no | profiles: standard, deep | `stat -c '%a %U:%G %n' /etc/crontab /etc/cron.d /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* 2>/dev/null` |
| `sys.accounts.uid_zero` | system_inspector | high | high | no | profiles: basic, standard, deep | `awk -F: '$3 == 0 {print $1}' /etc/passwd` |
| `sys.accounts.empty_passwords` | system_inspector | critical | high | yes | profiles: basic, standard, deep | `sudo awk -F: '$2 == "" {print $1}' /etc/shadow` |
| `sys.accounts.service_shells` | system_inspector | medium | medium | no | profiles: basic, standard, deep | `awk -F: '$3 > 0 && $3 < 1000 {print $1, $3, $7}' /etc/passwd` |
| `sys.accounts.sudo_nopasswd` | system_inspector | high | medium | yes | profiles: basic, standard, deep | `sudo grep -R -n NOPASSWD /etc/sudoers /etc/sudoers.d` |
| `sys.network.exposed_listeners` | system_inspector | low (varies: low, medium) | high | no | profiles: standard, deep | `ss -tln` |
| `sys.network.firewall` | system_inspector | medium (varies: medium, high) | medium | yes | profiles: standard, deep | `sudo nft list ruleset; sudo ufw status; sudo iptables -S` |
| `sys.kernel.kernel_randomize_va_space` | system_inspector | medium | high | no | profiles: basic, standard, deep | `cat /proc/sys/kernel/randomize_va_space` |
| `sys.kernel.kernel_kptr_restrict` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/kernel/kptr_restrict` |
| `sys.kernel.kernel_yama_ptrace_scope` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/kernel/yama/ptrace_scope` |
| `sys.kernel.net_ipv4_conf_all_rp_filter` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/net/ipv4/conf/all/rp_filter` |
| `sys.kernel.net_ipv4_tcp_syncookies` | system_inspector | medium | high | no | profiles: basic, standard, deep | `cat /proc/sys/net/ipv4/tcp_syncookies` |
| `sys.kernel.fs_suid_dumpable` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/fs/suid_dumpable` |
| `sys.mount.tmp` | system_inspector | low | high | no | profiles: standard, deep | `findmnt -no TARGET,OPTIONS --target /tmp` |
| `sys.mount.var_tmp` | system_inspector | low | high | no | profiles: standard, deep | `findmnt -no TARGET,OPTIONS --target /var/tmp` |
| `sys.mount.dev_shm` | system_inspector | low | high | no | profiles: standard, deep | `findmnt -no TARGET,OPTIONS --target /dev/shm` |
| `sys.kernel.mac_enforcement` | system_inspector | high | medium | no | profiles: standard, deep | `sudo aa-status --json; getenforce` |
| `sys.kernel.auditd` | system_inspector | low | high | yes | profiles: standard, deep | `sudo auditctl -s` |
| `sys.system.automatic_updates` | system_inspector | medium | medium | no | profiles: standard, deep | `apt-config dump \| grep -E 'Update-Package-Lists\|Unattended-Upgrade'` |
| `sys.files.unexpected_suid_sgid` | system_inspector | high (varies: low, medium, high) | medium | no | profiles: standard, deep | `find /usr /opt /etc -xdev -type f -perm /6000 -print` |
| `sys.files.world_writable_directories` | system_inspector | high | high | no | profiles: standard, deep | `find /usr /opt /etc -xdev -type d -perm -0002 ! -perm -1000 -print` |
| `sys.package_updates` | system_inspector | low | medium | no | profiles: standard, deep | `apt list --upgradable` |
<!-- checks:end -->

### One result per subject

Checks that cover several items report one result per item, each with its own `subject` and fingerprint, so that `diff` can detect new and resolved items:

| Check | Subject on `fail` |
| --- | --- |
| `sys.network.exposed_listeners` | `tcp:<address>:<port>` |
| `sys.files.unexpected_suid_sgid`, `sys.files.world_writable_directories` | path |
| `sys.accounts.service_shells` | account |
| `sys.files.cron_permissions`, `sys.ssh.host_key_permissions` | path |

Only failures are broken down; with no failures, a single summary `pass` is reported. Each check reports at most 200 results, and the rest are summarized in one result whose subject ends in `:overflow`.

### Notable details

- **Listeners:** read with `ss -tln` without privileges; the process name is fetched with `ss -tlnp` when possible. General listeners are `low`; administration and database ports or processes are `medium`. If UFW or iptables has a verifiable deny-by-default inbound policy and no allow rule for the port, the listener drops to `low`. For IPv6, that only happens when UFW reports IPv6 coverage.
- **Allowlists:** `--listener-allowlist` accepts `port:443`, `port:1714-1764`, `process:nginx` and `subject:tcp:127.0.0.1:*`. `--suid-allowlist` and `--service-account-allowlist` accept paths, names or globs. In `config.toml`, `allowed_listener_ports`, `allowed_listener_processes`, `suid_baseline` and `service_shell_exceptions` are added to those lists. An unreadable or invalid list produces `unknown`.
- **SUID/SGID:** outside the baseline, `/var/lib/dpkg/info/*.list` is consulted. A file owned by a package is `low`, an unowned file is `high`, and a file of unknown origin is `medium` with low confidence. The default baseline also includes `chrome-sandbox` (under `/opt` or `/usr/share`), `nvidia-modprobe` and `spice-client-glib-usb-acl-helper`, but only when dpkg confirms a package owns them; an unowned copy is still reported. VirtualBox helpers are not in the baseline and are reported as `low` when a package owns them. `--suid-allowlist` replaces the whole default baseline, these entries included.
- **File walk:** does not follow symlinks, does not cross filesystems, and skips network mounts and names such as `.git`, `node_modules` or `.venv` (extend them with `walk_pruned_names`). `--exclude-path` adds absolute paths. The limits are `--walk-max-entries` (2,000,000 per root) and `--walk-timeout` (120 s). An incomplete walk keeps the failures it found and, if there are none, reports `unknown`.
- **HSTS:** fails when the header is missing or `max-age` is below 31536000 (configurable with `hsts_min_max_age`, never below 15552000). A missing `includeSubDomains` is reported as a note, because it should only be added when every subdomain supports HTTPS.
- **Certificates:** `web.tls_expiring` is `low` below `cert_warn_days` (14) and `high` below `cert_critical_days` (7). The evidence includes the issuer.
- **Unencrypted HTTP:** is `medium`. It drops to `low`, with the evidence "redirects to HTTPS", only when `--follow-redirects` confirms a chain of 301/308 redirects to HTTPS within scope.

## Output formats

`scan`, `system` and `report` accept `--format text|json|jsonl|md|sarif`.

- `text` (default): findings grouped by severity, `unknown` checks with their reason, and report metadata. It only uses color on a terminal and honors `NO_COLOR`.
- `json`: the full report, with every status and the metadata. `--output FILE` always writes this JSON, whatever the stdout format.
- `jsonl`: one line per finding (`"type": "finding"`), plus `report_metadata` and, with `--include-results`, `check_result` records for `pass` and `unknown`.
- `md`: escaped Markdown, suitable for issues or wikis.
- `sarif`: SARIF 2.1.0 with stable fingerprints, suppressions as `accepted`, and `unknown` results as notifications.

Results go to stdout; errors and progress go to stderr. `--quiet` silences progress and `--verbose` shows module status.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Successful run; the threshold was not reached. |
| 1 | `--fail-on` (`informational` … `critical`) was reached or, for `diff`, there are new findings or regressions (with `--fail-on any`, persistent ones too). |
| 2 | Invalid arguments, configuration, scope syntax or run selection. |
| 3 | Module, web connection, report file or storage error, or a migration refused by `teskat migrate`. |
| 4 | The target is out of scope or the scope file cannot be read. |

Execution errors take precedence over thresholds. An `unknown` result alone is not an error; an HTTP response that could not be obtained returns 3. Suppressed findings do not count towards `--fail-on`.

## Scope

The engine refuses any remote target that is not in the scope file: `--scope FILE`, `scope` in `config.toml`, `TESKAT_SCOPE` or `~/.config/teskat/scope.txt` (honors `XDG_CONFIG_HOME`). One entry per line; `#` starts a comment:

```text
https://app.example:8443/app   # base URL: scheme, host, port and path (and its child paths)
api.example:8443               # host:port
server.example                 # host on any port
192.0.2.10                     # literal IP
198.51.100.0/24                # CIDR (literal IPs only, not DNS-resolved names)
```

`localhost`, `127.0.0.0/8` and `::1` are exempt. An invalid entry produces an error naming its line (exit code 2), never "out of scope". Redirects and the crawl also honor the scope. The scope does not prove you are authorized: get authorization before scanning.

## History and comparison

`scan` and `system` save every run to `~/.local/share/teskat/teskat.db` (honors `XDG_DATA_HOME`). Change the location with `--db`, `db` in `config.toml` or `TESKAT_DB`. `--no-save` skips saving, and `--label` assigns a label that is unique per target. `system` identifies the machine as `host:<hostname>`.

Each result's fingerprint combines module, `check_id`, normalized target and `subject`. `diff [A B]` compares two IDs or labels of the same target (by default, the two most recent runs) and classifies each finding:

- **new**: new.
- **regression**: goes from `pass` to `fail`.
- **persistent**: still failing; a severity change is flagged.
- **resolved**: goes from `fail` to `pass`, or a subject disappears from a check that was fully evaluated.
- **unknown**: could not be verified.
- **suppressed**: matches a suppression.

A failure is never treated as resolved without a later complete evaluation.

In text format, `diff` shows only what changed by default: **new**, **regression**, **resolved**, **suppressed**, **unknown**, and **persistent** findings whose severity changed. Unchanged persistent findings are summarized in a final line, `N persistent (use --all to list)`; `--all` lists them. `--format json` always includes every change, and `--fail-on` does not depend on what is displayed.

When an older database is opened, Teskat migrates it (current version: 5) without rewriting or reinterpreting its rows. Runs from before per-subject results are marked as aggregated. When they are compared with a new run, their aggregated subjects, and the new subjects of the same check, are reported as `unknown`, not as resolved or new.

## Configuration

`~/.config/teskat/config.toml` (honors `XDG_CONFIG_HOME` and `TESKAT_CONFIG`; `--config` selects another file). Precedence is **CLI > environment > `config.toml` > defaults**. Unknown keys and invalid values are errors that name the line. `teskat config show` prints each value and where it came from.

```toml
profile = "standard"                 # basic | standard | deep
fail_on = "medium"                   # informational | low | medium | high | critical
db = "/home/me/.local/share/teskat/teskat.db"
scope = "/home/me/.config/teskat/scope.txt"
allowed_listener_ports = [22, "1714-1764"]
allowed_listener_processes = ["nginx"]
suid_baseline = ["/opt/vendor/bin/*"]
service_shell_exceptions = ["svc-*"]
walk_pruned_names = ["build"]
walk_max_entries = 1000000
walk_max_seconds = 90.0
cert_warn_days = 14
cert_critical_days = 7
hsts_min_max_age = 31536000          # lowest accepted value: 15552000
```

If the file is writable by the group or by others, a warning suggests `chmod go-w`.

## Suppressions

Accepted-risk suppressions live in `~/.config/teskat/suppressions.toml` (or `--suppressions`, `TESKAT_SUPPRESSIONS`) and are managed with `teskat suppress add|list|remove|prune`. Each entry requires an exact `check_id`, a reason and an expiry at most 365 days away. `subject` accepts globs, and `target` limits the suppression to one target.

```toml
[[suppressions]]
check_id = "sys.network.exposed_listeners"
subject = "tcp:0.0.0.0:80*"
reason = "Development server accepted until the migration"
expires = "2027-06-01"
created = "2026-12-12"
```

Suppressions apply to displayed results, to `--fail-on` and to `diff` (`SUPPRESSED`). They **never** change what is stored in SQLite, and they never hide module errors or `unknown` results. Expired entries trigger a warning and are ignored. A file that is writable by the group or by others is **not applied**, because another user could use it to hide findings. `suppress add` creates the file with mode 0600.

## Scheduled runs

With cron (every Monday at 03:00):

```cron
0 3 * * 1 /path/to/.venv/bin/teskat system --quiet --fail-on medium --suppressions ~/.config/teskat/suppressions.toml
```

With a systemd user timer (`~/.config/systemd/user/`):

```ini
# teskat.service
[Unit]
Description=Teskat local audit

[Service]
Type=oneshot
ExecStart=%h/.local/venvs/teskat/bin/teskat system --quiet --fail-on high
```

```ini
# teskat.timer
[Unit]
Description=Weekly Teskat audit

[Timer]
OnCalendar=Mon 03:00
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now teskat.timer
journalctl --user -u teskat.service
```

An exit code of 1 marks the service as failed, which works as an alert. For checks that need root, use a system service instead of a user one.

## Limitations

- **Tested on Debian and Ubuntu.** Paths, the SUID baseline, package provenance (dpkg) and updates (APT) assume those distributions. On Fedora, Arch, Alpine and others, several checks will be `unknown` or will need their allowlists adjusted.
- Without root, checks marked "Root: yes" are `unknown`. Without `sshd -T`, SSH settings are read with medium confidence and not every `Match` block is evaluated.
- Firewall analysis interprets UFW, nftables and iptables conservatively and does not guarantee that a port is unreachable from every network.
- The web inspector makes passive requests: the presence of a header does not prove its policy is effective, and one URL does not represent the whole application.
- Results reflect the state at the time of the run; a `pass` does not guarantee the absence of vulnerabilities.

## Database privacy

The database and the reports contain sensitive information: host names, ports, accounts, paths and configuration. Teskat:

- Keeps the database at mode 0600 and the data directory (and any directory it creates) at 0700, and fixes both every time it opens the database. An existing directory you choose is never changed, but it is refused if other users can write to it without the sticky bit.
- Does not follow symbolic links: it refuses a linked database or data directory, and an `--output`, `--scope`, `--config` or suppressions file that is a link (even a dangling one). `--output` reports are created with mode 0600.
- Does not store cookie values, response headers or bodies: only cookie names and missing attributes. Redirect URLs are shown without their query string or fragment (`?[redacted]`), because they can carry tokens.
- Sends nothing off the machine.

Even so, review the database and reports before sharing them, and keep them out of public repositories.

## Development

```bash
python -m pip install -e '.[dev]'
pytest -q
ruff check .
python scripts/gen_checks_doc.py   # regenerates the checks table in both READMEs
```

`teskat system --root PATH` audits a fixture file tree without running host commands or saving history; the report marks it as `test-root:`. See the [architecture](docs/architecture.md) (Spanish), the [roadmap](ROADMAP.md), the [contributing guide](CONTRIBUTING.md) (including how to add a check), the [security policy](SECURITY.md) and the [CHANGELOG](CHANGELOG.md). [MIT](LICENSE) license.
