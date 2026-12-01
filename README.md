# NetBox Discovery

[![Discovery validation](https://github.com/bnrohit/netbox-discovery/actions/workflows/ci.yml/badge.svg)](https://github.com/bnrohit/netbox-discovery/actions/workflows/ci.yml)

**Evidence-driven network inventory and safe NetBox reconciliation for multi-vendor networks.** Python · Flask · LibreNMS · Meraki · ExtremeCloud IQ · NetBox.

**Find every device on your network, prove where it lives, and keep NetBox honest — from one web app your whole team can run.**

NetBox Discovery is a set of discovery collectors plus a small Flask web app that sits next to a [NetBox](https://netbox.dev) instance. It pulls evidence from the sources you already have — the Meraki Dashboard API, LibreNMS (FDB / ARP / LLDP-CDP tables), CUCM TFTP for Cisco phones, nmap sweeps, and direct device logins — merges it into one record per device, and reconciles it against NetBox. What is missing can be added to NetBox with one click; what disagrees is reported as a conflict, never silently "fixed". Two Excel register exports (as-recorded and live-verified) are built in.

![Architecture](docs/architecture.svg)

> Screenshots: the UI is a set of server-rendered pages (Dashboard, Scan, Reconciliation, Conflicts, Coverage, LLDP map, nmap, Deep Scan, Excel, Verify rooms, Photos, Changes, History, Admin). See the architecture diagram above; a demo instance is the fastest way to see the pages themselves.

## What is new in the accuracy and usability update

- **Inventory explorer:** search recorded devices by name, IP, MAC, serial, model or feeding port; filter by site and role and browse 100 records at a time. Source and generation time are always visible. This view does not perform a live scan.
- **Faster evidence lookup:** FDB and ARP indexes are built once per LibreNMS load, avoiding repeated full-table searches for every MAC. Duplicate sightings on the same port no longer produce a false edge-port tie.
- **Review-first accuracy:** contradictory site, serial, MAC, name and ARP evidence is not silently treated as a confirmed identity. Existing primary IPs block a new device write. These checks do not replace manual reconciliation.
- **Secure clients:** LibreNMS verifies TLS by default. For an internal CA, configure `LIBRENMS_CA_BUNDLE` with the path to a trusted PEM CA certificate. NetBox GET pagination cannot redirect credentials to a different origin; writes require explicit apply mode.
- **Validation:** run `python -m unittest discover -s tests -v` after installing both requirements files. CI checks Python 3.11/3.12, dependency consistency and known vulnerabilities. Hardware/API integration still needs staging validation.

## Releases

See [CHANGELOG.md](CHANGELOG.md) for the v0.1.0 candidate. Maintainers can publish a tested release from Actions → Publish verified release on main. The workflow reruns tests and the dependency audit before creating the tag and release.

## E-Rate infrastructure register

The Excel web page now uses an evidence-first, closet-grouped workbook with power, lifecycle, AP firmware, quarantine, and per-school/UPS planning totals. Read [the register configuration and verification guide](docs/ERATE_REGISTER.md). Raw NetBox and legacy endpoint exports remain separate CLI tools.

## Features

- **ExtremeCloud IQ AP collector** — paginated AP enumeration, bounded retry for rate limits and transient HTTP errors, and merge-only creation of proven identities. Run `python discover_xiq.py` first (dry-run).

- **Find → login → info pipeline (Deep Scan).** For a site or a subnet: devices are *found* (LLDP/CDP + nmap + API collectors), then the app *logs in* with the credential class that fits the device (Cisco IOS, legacy Cisco, Linux) — one attempt per device — and *pulls info* (hostname, model, serial, OS version, uptime). Everything merges into a single record per device. A device that refuses login stays in the results with the outcome stated; it is never dropped.
- **Collectors** for Meraki switches/APs, IP cameras, Cisco phones & ATAs, and Axis speakers/paging — all dry-run by default, `--apply` to write.
- **Reconciliation view** — collector totals vs NetBox vs the Excel register, with itemized mismatches.
- **Conflicts view** — devices filed under the HQ site with another site's addresses, duplicate MACs, duplicate IPs, duplicate names. Report-only; the app never moves a device on its own.
- **Coverage panel** — every source shown as FEEDING or BLOCKED *with the reason* and the data's timestamp. Nothing is silently skipped.
- **Run tracking + Changes view** — every run stores its full device list; pick any two runs of a collector and see what is new, missing, or moved.
- **Two-mode Excel register** — *From NetBox* (pure NetBox as it stands) and *Verified — live check* (a fresh live pass first, then the workbook, including a **Differences from NetBox** sheet that becomes the team's work list). Both include an **MDF/IDF Overview** sheet: one row per closet with device counts by class and UPS model/serial.
- **Field verification in NetBox** — techs confirm or correct a device's room, and the write goes *through to NetBox* (rooms are NetBox Locations under the site; missing locations are created). Closet (MDF/IDF) photos attach as image attachments on the NetBox rack record. The app keeps **no shadow data of record** — its History is an audit log only.
- **Admin page** — admins manage every credential (Meraki key, ExtremeCloud IQ token, NetBox token, device-login classes, LibreNMS) as **write-only** fields: the page shows *Set / Not set* and who changed what when — never a value. Saving a NetBox token immediately runs a live read-only authentication check and shows who it connected as and whether the token can write.
- **Account recovery & hardening** — admin-managed users (create / disable / reset with a one-time temporary password), forgot-password by emailed one-time link (hashed, single-use, 30-minute expiry, generic responses), forced password change at first login, 5-failure / 15-minute lockout, full login audit with source IP, httponly sessions with 8-hour idle timeout, security headers, optional direct TLS.

## How it works

### The proof rules

Discovery is only useful if the records are *right*. These rules are enforced everywhere (and restated on the Coverage page):

- **A device's site is proven, never guessed** — from the feeding switch's site in NetBox, the site code in the switch hostname, or the learned addressing plan (second-octet → site, by majority vote over devices already in NetBox).
- **Rack-first placement** — a device goes in the rack/closet its evidence proves; endpoints (phones, cameras, APs) are placed in the room they serve, never in an MDF/IDF, with the feeding switch + port stored as connection data.
- **Cables only on proven edge ports** — a cable is recorded only when the feeding switch port is proven by FDB/LLDP evidence.
- **"Not live" needs two independent sources** before a device is called dead.
- **Merge-only writes** — the scripts create what is missing; they never delete and never overwrite fields on existing devices.

### Architecture

- `discover_*.py` + `netbox_common.py` / `librenms_common.py` — the collectors and shared clients. NetBox access is API mode (token set) or snapshot mode (JSON files under `data/`, read-only) so dry-runs work anywhere.
- `webapp/app.py` — the Flask front end (server-rendered pages, no build step). It shells out to the collectors, stores run results under `webapp/runs/`, and writes to NetBox only through the token-gated helpers (`webapp/nbwrite.py`) or the scripts' `--apply`.
- `webapp/nbdata.py` / `excel_verified.py` / `excel_merge.py` — the read models behind reconciliation, conflicts, coverage, and the Verified Excel.
- State on disk is deliberately boring: one `.env` (mode 600) for all secrets, `users.json` for accounts (hashed passwords), `history.jsonl` as the audit log. NetBox is the only system of record for device data.

## Requirements

- Python 3.11+ and `nmap` on the app host
- A NetBox 4.x instance (API token — **v2 recommended**, see below)
- LibreNMS with API or snapshot access (the switch-evidence source: FDB, ARP, LLDP/CDP)
- Optional: Meraki Dashboard API key, CUCM TFTP servers, an SMTP relay for password-reset mail
- Network reachability from the app host to your switches/hosts for the login step

## Install

For a quick environment check, run `python doctor.py` after cloning. It checks configuration presence, local runtime prerequisites and installed libraries without sending credentials, contacting network devices or modifying files.

```bash
git clone https://github.com/bnrohit/netbox-discovery.git
cd netbox-discovery

# 1. Collectors environment
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 2. Configuration
cp config.example.env .env
chmod 600 .env
#    edit .env - at minimum NETBOX_URL and NETBOX_API_TOKEN

# 3. First dry-run (writes nothing)
.venv/bin/python discover_cameras.py
.venv/bin/python discover_phones.py
.venv/bin/python netbox_to_excel.py

# 4. Web app environment
cd webapp
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 5. Create the first accounts (admin, admin2, operator by default -
#    edit setup_users.py to match your team). Temporary passwords are
#    written ONCE to INITIAL-CREDENTIALS.txt (mode 600).
.venv/bin/python setup_users.py

# 6. Run it (binds 127.0.0.1:8080 by default)
.venv/bin/python app.py
```

Open http://127.0.0.1:8080, log in with a temporary password (you will be forced to change it), then open the **Admin** page and set your credentials there — from then on they are managed in the UI, write-only.

**NetBox token:** create a dedicated service account in NetBox and give it an API token with *Write enabled*, ideally restricted under *Allowed IPs* to the app host. **Use a v2 token** (`nbt_…`, Bearer auth — supported throughout this codebase); v1 tokens still work but are deprecated upstream. Until a valid write token is saved, the app runs against snapshot data and every NetBox-write button stays disabled with the reason shown.

**Production serving:** run it as a service with the bundled unit (`webapp/netbox-discovery-web.service`, adjust user/paths) behind your reverse proxy for TLS — or set `NBW_HOST` to the LAN address and drop `cert.pem`/`key.pem` into `webapp/tls/` for direct HTTPS. Keep it LAN-only; it is an internal tool.

## Configuration (`.env`)

| Key | Used by | Notes |
| --- | --- | --- |
| `NETBOX_URL` | all | NetBox base URL. |
| `NETBOX_API_TOKEN` | all | v2 (`nbt_…`, Bearer) preferred; v1 accepted. No token = snapshot mode. |
| `NETBOX_SNAPSHOT_DIR` | scripts | Snapshot JSON folder (default `./data`). |
| `HQ_SITE_SLUG` | web app | HQ site slug for the Conflicts view (default `NOC`). |
| `MERAKI_API_KEY` | Meraki collector | Dashboard API key (read-only is enough). |
| `MERAKI_ORG_ID` | Meraki collector | Your Meraki organization id. |
| `XIQ_API_TOKEN` | XIQ collector, web app | Read-only ExtremeCloud IQ bearer token. |
| `LIBRENMS_URL` / `LIBRENMS_API_TOKEN` | scripts, web app | Token optional; snapshots used without it. |
| `TFTP_SERVERS` | phone collector | Comma-separated CUCM TFTP addresses (HTTP :6970, no credentials). |
| `CISCO_NWADMIN_USERNAME` / `CISCO_NWADMIN_PASSWORD` | web app | Current Cisco IOS login class. |
| `CISCO_OLD_USERNAME` / `CISCO_OLD_PASSWORD` | web app | Legacy Cisco login class. |
| `LINUX_USERNAME` / `LINUX_PASSWORD` | web app | Linux host login class. |
| `SMTP_RELAY` / `MAIL_FROM` | web app | Forgot-password mail. Unset = reset mail disabled. |

Environment variables of the same names override `.env`. Everything in `.env` can also be managed from the Admin page.

Deployment policy is now configured in `.env`, without editing collector code. See [Deployment policy and staging checklist](docs/DEPLOYMENT.md) for settings, migration and XIQ instructions.

## Security model

- **Credentials are write-only.** The Admin page never displays a value — only *Set / Not set*, changed-by and changed-at. Values live solely in the mode-600 `.env`.
- **One login attempt per device per credential class.** No password spraying, no retry loops; nmap defaults are gentle (`-T3`, defined port lists, no aggressive/OS-scan default).
- **Everything is audited.** Logins, failures, lockouts, admin changes (which key, who, when — never the value), scans, and writes go to the History log. If your security scanner asks why this host touches devices, that log is the answer.
- **Dry-run by default.** Collectors write only with `--apply`; web-app writes are token-gated and surface the NetBox API's real error when they fail.
- **Accounts:** hashed passwords (werkzeug), minimum length 10, forced change at first login and after an admin reset, 5-failure lockout for 15 minutes, httponly + SameSite sessions with 8-hour idle timeout and real logout invalidation, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`.
- **Exposure:** binds `127.0.0.1` by default; serve it on your LAN only, behind a proxy or with TLS. There is no reason for this app to face the internet.
- Run the service as a non-root user; keep `.env`, `users.json` and TLS keys at mode 600.

## Roadmap & limitations

- An explicit `SITE_CIDR_MAP` supports arbitrary IPv4/IPv6 site networks, with longest-prefix matching; without it, legacy 10.x second-octet inference remains.
- Subnet scans (nmap / Deep Scan) accept RFC1918 ranges of /16 or smaller.
- ExtremeCloud IQ AP inventory is available via the XIQ collector; live tenant validation is required before enabling apply.
- Direct switch SSH is not used as a bulk evidence source — LLDP/FDB/ARP ride LibreNMS polls by design; per-device logins do use SSH (with a legacy-algorithm fallback for old IOS).
- Snapshot exports are age-checked (24 hours by default); stale or missing required LibreNMS exports block collector apply. File mtime is not device poll time.

## License

MIT — see [LICENSE](LICENSE).
