#!/usr/bin/env python3
"""
nbdata.py - read-only JSON data service for the NetBox Discovery web app.

Run with the SCRIPTS venv python (it imports netbox_common / librenms_common
from the parent folder). Emits one JSON document on stdout. Never writes.

Subcommands:
  state            NetBox dataset (snapshot or API), conflicts, closets,
                   per-site role/UPS counts, snapshot freshness.
  lldp             LLDP/CDP neighbor table from LibreNMS + freshness.
  excelinfo PATH   Totals + per-role counts parsed from a register workbook.
"""
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent          # webapp/
SCRIPTS = HERE.parent                            # netbox-discovery/
sys.path.insert(0, str(SCRIPTS))
os.chdir(str(SCRIPTS))

from netbox_common import NetBox, fmt_mac, norm_mac  # noqa: E402

DATA = SCRIPTS / "data"

# Slug of the headquarters site in NetBox. Devices filed under this site
# whose IP belongs to another site (per the learned addressing plan) are
# reported as conflicts. Set HQ_SITE_SLUG if your HQ site has another slug.
HQ_SITE = os.environ.get("HQ_SITE_SLUG", "NOC").upper()


def snap_time(name):
    p = DATA / name
    if p.exists():
        return datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    return ""


def is_ups(d):
    t = (d.get("type") or "").lower()
    r = (d.get("role") or "").lower()
    return r.startswith("power") or "ups" in t or "uninterruptible" in t


def closet_stem(name):
    """Register v5 naming convention: the closet a device belongs to.
    Explicit IDF/MDF tokens win; otherwise the switch-name convention
    (site code + 'S' + closet/SEC number + switch number, stack suffix
    stripped) groups a closet's switches together."""
    import re
    u = (name or "").upper()
    m = re.search(r"(IDF\s*\d+-\d+|MDF\s*\d+|IDF\s*\d+|MDF)", u)
    if m:
        return m.group(1).replace(" ", "")
    base = re.sub(r"-\d+$", "", u)
    m = re.match(r"^([A-Z]+S)(\d{2})\d+$", base)
    if m:
        return m.group(1) + m.group(2)
    return u


def octet_site_map(devices):
    """Addressing plan learned from the data: majority vote of
    addressed devices per second octet (>=3 votes and >=60%)."""
    votes = defaultdict(Counter)
    for d in devices:
        ip = (d.get("ip") or "").split("/")[0]
        p = ip.split(".")
        if len(p) == 4 and p[0] == "10" and d.get("site"):
            votes[p[1]][d["site"]] += 1
    out = {}
    for octet, cnt in votes.items():
        site, n = cnt.most_common(1)[0]
        if n >= 3 and n >= 0.6 * sum(cnt.values()):
            out[octet] = site
    return out


def build_state():
    nb = NetBox(apply=False)
    macs_by_name = defaultdict(list)
    # Prefer the RAW snapshot MAC table: NetBox.by_mac collapses a MAC that
    # sits on two devices down to one owner, which would hide exactly the
    # duplicate-MAC conflicts this service exists to surface.
    raw_mac_file = DATA / "nb_macs.jsonl"
    name_by_id = {d.get("id"): d.get("name") for d in nb.devices}
    if raw_mac_file.exists():
        for line in raw_mac_file.read_text().splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            nm = name_by_id.get(row.get("device_id"))
            if nm and row.get("mac"):
                macs_by_name[nm].append(fmt_mac(row["mac"]))
    else:
        for mac, devname in nb.by_mac.items():
            macs_by_name[devname].append(fmt_mac(mac))
    conn = {}
    for d in nb.devices:
        c = nb.connection_for(d.get("name", ""))
        if c:
            conn[d["name"]] = {"peer": c[0][0], "peer_port": c[0][1],
                               "my_port": c[0][2]}
    devices = []
    for d in nb.devices:
        devices.append({
            "id": d.get("id"), "name": d.get("name", ""),
            "site": d.get("site", ""), "role": d.get("role", ""),
            "type": d.get("type", ""), "mfr": d.get("mfr", ""),
            "serial": d.get("serial", ""),
            "ip": (d.get("ip") or "").split("/")[0],
            "macs": sorted(macs_by_name.get(d.get("name", ""), [])),
            "status": d.get("status", ""),
            "conn": conn.get(d.get("name", "")),
            "ups": is_ups(d),
        })
    o2s = octet_site_map(nb.devices)

    # ---- conflicts (report only; nothing is ever auto-fixed) ----
    noc_school = []
    for d in devices:
        p = d["ip"].split(".")
        if d["site"].upper() == HQ_SITE and len(p) == 4 and p[0] == "10":
            mapped = o2s.get(p[1])
            if mapped and mapped.upper() != HQ_SITE:
                noc_school.append({"name": d["name"], "ip": d["ip"],
                                   "filed_site": HQ_SITE, "address_site": mapped,
                                   "role": d["role"], "type": d["type"],
                                   "macs": d["macs"]})
    by_mac = defaultdict(set)
    name_by_id = {}
    for d in devices:
        name_by_id[d["id"]] = d["name"]
        for m in d["macs"]:
            by_mac[norm_mac(m)].add(d["name"])
    dup_macs = [{"mac": fmt_mac(m), "devices": sorted(v)}
                for m, v in sorted(by_mac.items()) if len(v) > 1]
    by_ip = defaultdict(set)
    for d in devices:
        if d["ip"]:
            by_ip[d["ip"]].add(d["name"])
    dup_ips = [{"ip": ip, "devices": sorted(v)}
               for ip, v in sorted(by_ip.items()) if len(v) > 1]
    name_count = Counter(d["name"] for d in devices if d["name"])
    dup_names = [{"name": n, "count": c}
                 for n, c in sorted(name_count.items()) if c > 1]

    # ---- closets, grouped by the Register naming convention ----
    anchors = {}
    for d in devices:
        if d["role"] == "switch" or "IDF" in d["name"].upper() \
                or "MDF" in d["name"].upper():
            anchors.setdefault((d["site"], d["name"]), d)
    members = defaultdict(list)
    for d in devices:
        if d["conn"]:
            for (site, aname) in anchors:
                if aname == d["conn"]["peer"]:
                    members[(site, aname)].append(d)
                    break
    groups = {}
    for (site, aname), anchor in anchors.items():
        stem = closet_stem(aname)
        g = groups.setdefault((site, stem),
                              {"site": site, "closet": stem, "anchors": [],
                               "members": {}})
        g["anchors"].append(aname)
        for m in members.get((site, aname), []):
            g["members"][m["name"]] = m
    closets = []
    for (site, stem), g in sorted(groups.items()):
        mem = list(g["members"].values())
        named_closet = "IDF" in stem or "MDF" in stem
        if not mem and not named_closet:
            continue  # a lone switch feeding nothing recorded is not a closet row
        ups = [m for m in mem if m["ups"]]
        counts = Counter(m["role"] for m in mem)
        closets.append({
            "site": site, "closet": stem, "anchors": sorted(g["anchors"]),
            "anchor_role": "switch", "anchor_type": "",
            "fed": len(mem),
            "switches": counts.get("switch", 0),
            "aps": counts.get("access-point", 0),
            "phones": counts.get("voice", 0),
            "cameras": counts.get("security", 0),
            "speakers": counts.get("intercom-paging", 0),
            "ups_count": len(ups),
            "ups": [{"name": u["name"], "type": u["type"],
                     "serial": u["serial"]} for u in ups],
        })

    per_site = {}
    for d in devices:
        s = per_site.setdefault(d["site"] or "(no site)",
                                {"total": 0, "roles": Counter(), "ups": 0})
        s["total"] += 1
        s["roles"][d["role"]] += 1
        if d["ups"]:
            s["ups"] += 1
    for s in per_site.values():
        s["roles"] = dict(s["roles"])

    return {
        "mode": nb.mode,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "snapshot_times": {f: snap_time(f) for f in
                           ("nb_devices.jsonl", "nb_macs.jsonl",
                            "nb_cables.jsonl", "nb_sites.jsonl")},
        "total": len(devices),
        "sites": nb.sites,
        "devices": devices,
        "per_site": per_site,
        "role_counts": dict(Counter(d["role"] for d in devices)),
        "ups_total": sum(1 for d in devices if d["ups"]),
        "octet_sites": o2s,
        "conflicts": {
            "noc_school_addresses": noc_school,
            "duplicate_macs": dup_macs,
            "duplicate_ips": dup_ips,
            "duplicate_names": dup_names,
        },
        "closets": closets,
    }


def build_lldp():
    from librenms_common import LibreNMS
    ln = LibreNMS()
    rows = list(ln.lldp_neighbors())
    return {
        "mode": ln.mode,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "snapshot_times": {f: snap_time(f) for f in
                           ("lnms_links.json", "lnms_devices.json",
                            "lnms_fdb.json", "lnms_arp.json",
                            "lnms_ports.json")},
        "counts": {"devices": len(ln.devices), "ports": len(ln.ports),
                   "fdb": len(ln.fdb), "arp": len(ln.arp_rows),
                   "links": len(ln.links)},
        "neighbors": rows,
    }


def excel_info(path):
    from openpyxl import load_workbook
    wb = load_workbook(path, read_only=True, data_only=True)
    skip = {"Summary", "MDF-IDF Overview", "Differences from NetBox",
            "Sources"}
    per_role = Counter()
    per_role_names = defaultdict(list)
    all_names = []
    total = 0
    sheets = []
    for ws in wb.worksheets:
        sheets.append(ws.title)
        if ws.title in skip:
            continue
        for i, row in enumerate(ws.iter_rows(values_only=True)):
            if i < 2 or not row or not row[0]:
                continue
            if str(row[0]).startswith("=="):
                continue
            total += 1
            all_names.append(str(row[0]))
            if len(row) > 1 and row[1]:
                per_role[str(row[1])] += 1
                per_role_names[str(row[1])].append(str(row[0]))
    summary_total = None
    if "Summary" in wb.sheetnames:
        for row in wb["Summary"].iter_rows(values_only=True):
            for cell in row:
                if isinstance(cell, str) and cell.startswith("Total devices:"):
                    try:
                        summary_total = int(cell.split(":")[1].strip())
                    except Exception:
                        pass
    return {"file": str(path), "sheets": sheets,
            "site_sheets": len([s for s in sheets if s not in skip]),
            "device_rows": total, "summary_total": summary_total,
            "per_role": dict(per_role),
            "names": sorted(all_names),
            "per_role_names": {k: sorted(v) for k, v in per_role_names.items()}}


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "state"
    if cmd == "state":
        out = build_state()
    elif cmd == "lldp":
        out = build_lldp()
    elif cmd == "excelinfo":
        out = excel_info(sys.argv[2])
    else:
        print(json.dumps({"error": "unknown command"}))
        return 2
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
