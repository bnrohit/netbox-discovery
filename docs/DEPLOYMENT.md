# Deployment policy and staging checklist

## Configuration

Copy config.example.env to .env, protect it with mode 600, and keep it outside source control. Environment variables override file values. Restart the web service after editing its deployment configuration.

| Setting | Default | Purpose |
| --- | --- | --- |
| CAMERA_VLAN | 16 | Camera FDB VLAN |
| SPEAKER_VLAN | 18 | Axis paging FDB VLAN |
| VOICE_VLAN | 18 | Cisco phone FDB VLAN |
| CAMERA_CIDRS, SPEAKER_CIDRS | unset | Comma-separated CIDRs; explicit networks replace legacy 10.x.16/18.x inference |
| NON_CAMERA_PREFIXES | legacy defaults | Comma-separated excluded CIDRs; set all infrastructure exclusions explicitly |
| ENDPOINT_GATEWAY_CIDRS | unset | Gateway addresses as /32 CIDRs; set for nonlegacy deployments |
| SITE_CIDR_MAP | {} | JSON object of CIDR to exact NetBox site slug; longest prefix wins; unknown slugs rejected |
| NMAP_RANGES | unset | Preset RFC1918 IPv4 CIDRs /16 or smaller; not an authorization boundary |
| SNAPSHOT_MAX_AGE_HOURS | 24 | Maximum required LibreNMS export file age for apply |

Example site map: SITE_CIDR_MAP={"172.16.20.0/24":"site-a","192.168.10.0/24":"site-b"}. Explicit site maps disable the legacy learned IP fallback; recorded switch site evidence can still be used. Conflicting switch and IP site evidence remains unresolved. CIDR matching supports IPv6 but the existing IPv4 discovery and IP write paths are not IPv6 inventory support.

## XIQ APs

Set XIQ_API_TOKEN to a scoped read-only bearer token. The collector calls the documented GET /devices endpoint at https://api.extremecloudiq.com, using 100 records per page and the detail view. It reads all pages before planning writes, rejects inconsistent counts or repeated IDs, retries HTTP 429/502/503/504 at most three times with bounded backoff, and refuses redirects. No XIQ configuration is modified.

Run from the repository root:

    .venv/bin/python discover_xiq.py
    .venv/bin/python discover_xiq.py --limit 5

The second command limits planned additions, not API enumeration. Existing serials, names and MACs are skipped; duplicate or incomplete identities and unresolved sites are skipped. AP models must exist in NetBox (XIQ product underscores are normalized to hyphens); create the proper device types manually before apply. No cable is invented and IP is only written for a connected AP with a valid IPv4 address and explicit mask. Cloud inventory does not establish current physical placement. Test model naming, fields and token permissions in your tenant. The web app's XIQ scan and reconciliation are integrated; Verified Excel still does not query XIQ directly.

API reference: https://extremecloudiq.com/api-docs/api-reference.html

## Staging acceptance checklist

1. Use a separate NetBox instance or designated test site and a low-privilege account. Back up NetBox and export the current inventory before any apply.
2. Run doctor.py, install requirements and run python -m unittest discover -s tests -v. Review CI and dependency audit.
3. Use HTTPS. Install the internal CA and configure LIBRENMS_CA_BUNDLE (NetBox can use REQUESTS_CA_BUNDLE). Do not disable certificate validation. Check canonical API URL if pagination redirects are refused.
4. Test NetBox v2 bearer or legacy v1 token with read permissions first. Enable writes only for a dedicated service account with the necessary object permissions and allowed source IPs. Verify that snapshot mode and read-only tokens cannot write.
5. Validate the site map and VLANs against known devices. Run dry-run collectors and compare name, MAC, serial, site, role, model and port to independent switch records. Ambiguous site/port evidence is review-only. VLAN membership alone is not device identity.
6. Inspect Coverage for missing, stale or future-dated snapshots. Snapshot file modification time is a proxy for export age, not polling time. API results may contain stale polled data too; check source poll timestamps independently. Required LibreNMS snapshot files must be fresh before apply. Snapshot precedence is unchanged: existing LibreNMS exports are preferred over API access.
7. Generate Verified Excel and inspect Sources and Differences. Never interpret stale export absence as proof a device is offline.
8. In staging, apply a single known candidate, check NetBox device, interfaces, address and cable; rerun dry-run and confirm no duplicate. A failed multi-step create may leave a partial device, so inspect it manually before retry; no automatic rollback or deletion occurs.
9. Validate room updates and photo attachment with a test record; ambiguous names and rooms must fail without modifying records. These are explicit field-verification edits, not merge-only collector writes.
10. Promote only after API, UI, workbook and real device validation. No direct production deployment is part of the repository CI.

## Troubleshooting

- 401/403: verify token scope, expiry, API URL and account permissions. A configured token is not evidence of successful authentication.
- TLS/redirect: check certificate trust and canonical host; do not bypass checks.
- Missing site: add a correct CIDR mapping or correct the recorded feeding switch; do not guess.
- Edge tie or infrastructure port: inspect independent switch tables; leave the cable unset.
- Duplicate identity or IP: use NetBox Conflicts and reconcile manually before creating anything.
- Snapshot stale/missing: regenerate all required export files from the intended source. Do not simply touch old files.
- XIQ 429: respect the rate-limit response; if the bounded retry budget is exceeded, rerun later. No partial page inventory is applied.
