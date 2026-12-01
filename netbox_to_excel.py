#!/usr/bin/env python3
"""
netbox_to_excel.py - generate the register-style Excel workbook from NetBox.

Output: one Summary sheet (estate totals + per-site counts) and one sheet
per site with every device at that site, in the spirit of the team's
Register v5 workbook (network-device-register-by-site).

Reads NetBox through the API when NETBOX_API_TOKEN is set, otherwise from
the snapshot files in ./data (in snapshot mode the Connected To / Port
columns come from the snapshot's cable data).

Usage:
  python3 netbox_to_excel.py [--output netbox-register.xlsx]
"""

import argparse
import sys
from collections import Counter, defaultdict
from datetime import date

from openpyxl import Workbook
from openpyxl.styles import Font
from openpyxl.utils import get_column_letter

from netbox_common import NetBox, fail_and_exit, fmt_mac, norm_mac, setup_logging

COLUMNS = ["Name", "Role", "Type", "Serial", "Primary IP", "MAC", "Connected To", "Port", "Status"]
WIDTHS = [34, 16, 26, 18, 16, 19, 30, 14, 10]


def main():
    ap = argparse.ArgumentParser(description="Export NetBox devices to a register-style Excel workbook.")
    ap.add_argument("--output", default=f"netbox-register-{date.today().isoformat()}.xlsx",
                    help="output .xlsx filename (default: netbox-register-<today>.xlsx)")
    args = ap.parse_args()
    log = setup_logging("netbox_to_excel")
    try:
        nb = NetBox(apply=False, logger=log)
    except Exception as e:
        fail_and_exit(log, str(e))
    log.info("NetBox mode: %s (%d devices)", nb.mode, len(nb.devices))

    macs_by_name = defaultdict(list)
    for mac, devname in nb.by_mac.items():
        macs_by_name[devname].append(fmt_mac(mac))

    by_site = defaultdict(list)
    for d in nb.devices:
        by_site[d.get("site") or "(no site)"].append(d)

    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    ws.append(["NetBox device register"])
    ws.append([f"Generated {date.today().isoformat()} by netbox_to_excel.py "
               f"(source: NetBox {'API' if nb.mode == 'api' else 'snapshot'})"])
    ws.append([f"Total devices: {len(nb.devices)}"])
    ws.append([])
    ws.append(["Site", "Devices", "Switches", "Access Points", "Cameras (Security)",
               "Phones (Voice)", "Speakers/Paging", "Servers"])
    hdr = Font(bold=True)
    for cell in ws[5]:
        cell.font = hdr
    role_cols = {"switch": 3, "access-point": 4, "security": 5, "voice": 6,
                 "intercom-paging": 7, "server": 8}
    row = 6
    for site in sorted(by_site):
        counts = Counter(d.get("role", "") for d in by_site[site])
        vals = [site.upper(), len(by_site[site])]
        for slug, col in sorted(role_cols.items(), key=lambda kv: kv[1]):
            vals.append(counts.get(slug, 0))
        ws.append(vals)
        row += 1
    ws.append(["TOTAL", len(nb.devices)] +
              [sum(1 for d in nb.devices if d.get("role") == s)
               for s, _ in sorted(role_cols.items(), key=lambda kv: kv[1])])
    for cell in ws[row + 1]:
        cell.font = hdr
    for col, w in enumerate([14, 10, 11, 13, 18, 13, 16, 9], start=1):
        ws.column_dimensions[get_column_letter(col)].width = w

    site_names = {s["slug"]: s["name"] for s in nb.sites}
    for site in sorted(by_site):
        title = (site or "no-site").upper()[:31]
        sh = wb.create_sheet(title=title)
        sh.append([f"{site_names.get(site, site)} ({site.upper()}) - {len(by_site[site])} devices"])
        sh.append(COLUMNS)
        for cell in sh[2]:
            cell.font = hdr
        for d in sorted(by_site[site], key=lambda x: (x.get("role", ""), x.get("name", ""))):
            conn = nb.connection_for(d.get("name", ""))
            peer, peer_if = (conn[0][0], conn[0][1]) if conn else ("", "")
            sh.append([
                d.get("name", ""), d.get("role", ""), d.get("type", ""),
                d.get("serial", ""), (d.get("ip") or "").split("/")[0],
                ", ".join(sorted(macs_by_name.get(d.get("name", ""), []))),
                peer, peer_if, d.get("status", ""),
            ])
        for col, w in enumerate(WIDTHS, start=1):
            sh.column_dimensions[get_column_letter(col)].width = w
        sh.freeze_panes = "A3"
        sh.auto_filter.ref = f"A2:I{sh.max_row}"

    wb.save(args.output)
    log.info("wrote %s (%d site sheets, %d devices)", args.output, len(by_site), len(nb.devices))
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
