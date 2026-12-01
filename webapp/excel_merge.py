#!/usr/bin/env python3
"""
excel_merge.py - post-process a Mode 1 ("From NetBox") workbook: add the
MDF-IDF Overview sheet (closets from NetBox racks/anchors + cabled members)
and write a sidecar JSON with exact counts for the web app.

The workbook stays PURE NetBox data - no app-side records are merged in.
Verification columns state plainly what a records export cannot show.

Usage: excel_merge.py <workbook.xlsx>   (run with the scripts venv python)
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(HERE))
import os  # noqa: E402
os.chdir(str(SCRIPTS))

from openpyxl import load_workbook  # noqa: E402
from openpyxl.styles import Font  # noqa: E402
from openpyxl.utils import get_column_letter  # noqa: E402

import nbdata  # noqa: E402


def main():
    path = sys.argv[1]
    state = nbdata.build_state()
    wb = load_workbook(path)
    if "MDF-IDF Overview" in wb.sheetnames:
        del wb["MDF-IDF Overview"]
    ov = wb.create_sheet("MDF-IDF Overview", 1)
    hdr = Font(bold=True)
    ov.append(["MDF/IDF overview - from NetBox records (Mode 1). "
               "Closet = rack/anchor device in NetBox; members are the "
               "devices cabled to it."])
    ov.append(["Closet", "Site", "Devices cabled", "Switches", "APs fed",
               "Phones", "Cameras", "Speakers", "UPS in closet",
               "UPS model / serial", "Photo verified", "Rooms verified"])
    for cell in ov[2]:
        cell.font = hdr
    for c in state["closets"]:
        ov.append([c["closet"], c["site"].upper(), c["fed"], c["switches"],
                   c["aps"], c["phones"], c["cameras"], c["speakers"],
                   c["ups_count"],
                   "; ".join("%s / %s" % (u["type"], u["serial"])
                             for u in c["ups"]),
                   "see NetBox attachments (not in this export)",
                   "see NetBox locations (not in this export)"])
    for col, w in enumerate([30, 10, 14, 10, 9, 9, 10, 10, 12, 34, 30, 30],
                            start=1):
        ov.column_dimensions[get_column_letter(col)].width = w
    wb.save(path)
    sidecar = {"closets": len(state["closets"]),
               "closets_with_ups": sum(1 for c in state["closets"]
                                       if c["ups_count"]),
               "devices": state["total"], "ups_total": state["ups_total"]}
    Path(path + ".json").write_text(json.dumps(sidecar, indent=1))
    print("OVERVIEW closets: %d | devices: %d" % (sidecar["closets"],
                                                  sidecar["devices"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
