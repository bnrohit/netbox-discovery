# E-Rate infrastructure register

The web Excel page now produces a curated closet register in both modes. Recorded mode is fast and explicitly unverified; verified mode reads current identity-matched LibreNMS polls and XIQ connection status, plus optional site-approved evidence. The original raw NetBox and endpoint-focused exports remain available through their existing CLI scripts.

## Configuration

Keep evidence, model catalogs and real infrastructure exports outside the public repository. Configure these paths in the deployment .env:

- REGISTER_EVIDENCE_FILE: optional JSON array of records containing device_id, serial and/or mac, observations (at: timezone-aware ISO timestamp; source; result: up/down; independence_group). A removal requires disposition: removed, a written reason, and two independent current negative sources with no positive observation. No record is deleted.
- REGISTER_EVIDENCE_MAX_AGE_HOURS: defaults to 24.
- REGISTER_LIBRENMS_TIMEZONE: explicit IANA timezone for naive LibreNMS poll timestamps, if needed. Otherwise naive timestamps are not treated as proof.
- REGISTER_EXCLUDED_SITES: comma-separated site slugs, defaults to test-site.
- REGISTER_MODEL_CATALOG: optional JSON array of exact manufacturer/model records, with source and optional max_power_w, ups_capacity_w, end_of_life. Use manufacturer specifications, not estimated values. Never infer measured load from a nameplate.

Power fields on NetBox device custom fields (or snapshot rows): power_w, max_power_w, ups_capacity_w, power_source; optionally max_power_source and ups_capacity_source. End-of-life field: end_of_life. Missing values or unsourced ratings stay blank. UPS ratings are not load. AP loads are kept separate to avoid automatically double counting switch PoE load.

## Workbook layout

Summary by site; MDF-IDF Overview; site sheets grouped by authoritative rack or named MDF/IDF location; Access Points; Endpoints; Not answering; Removed; Needs review; Excluded; End of Life; Sources. School totals and closet power are formulas. The primary E-Rate count includes closet gear and APs, not endpoint or quarantine records. Every raw record is partitioned once, even if excluded. The EOL sheet is a cross-reference, not extra population. No arbitrary cable peer is used as a closet. The UPS planning figure uses editable 25% headroom and is suppressed for incomplete max ratings. Installed UPS rating sums are informational: validate redundancy, battery runtime, circuit limits, and actual PoE accounting before purchasing.

## Verification

Run `python erate_register.py --recorded --output register.xlsx` or omit --recorded for evidence-verified output. Check Sources, the population partition and unknown power values. If no current evidence is configured or available, review the quarantine rather than treating the recorded population as live. API compatibility, actual device coverage, original v5 sheet fidelity and production performance require staging validation with the real environment. Automated tests use synthetic fixtures only.
