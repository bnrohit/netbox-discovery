#!/usr/bin/env python3
"""Evidence-first school infrastructure register. Never writes to network or NetBox."""
import argparse
import ipaddress
import json
import math
import os
import re
import sys
from zoneinfo import ZoneInfo

import requests
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from netbox_common import NetBox, fmt_mac, norm_mac, setup_logging
from discover_xiq import list_devices

HEADERS = ["Name", "Role", "Model", "Serial", "IP Address", "MAC", "Closet",
           "Power (W)", "Max Power (W)", "End of Life", "Firmware",
           "Verification", "Evidence date (UTC)", "Method / source",
           "Power source", "NetBox ID", "Reason", "UPS capacity (W)", "Site"]
WIDTHS = [29, 19, 28, 20, 18, 22, 18, 15, 17, 18, 18, 22, 25, 44, 36, 13, 46, 19, 18]
CLOSET_ROLES = {"switch", "router", "firewall", "ups", "power-ups", "server",
                "storage", "wireless-controller", "network-controller"}
AP_ROLES = {"access-point", "wireless-ap"}
ENDPOINT_ROLES = {"security", "camera", "voice", "phone", "intercom-paging", "speaker"}
PASSIVE = re.compile(r"\b(cable tray|blanking panel|blank panel|rack shelf|shelf|sanitation|patch panel|cable management)\b", re.I)


def text(value):
    """Keep external strings as literal spreadsheet cells, never formulas."""
    s = str(value or "")
    return "'" + s if s.startswith(("=", "+", "-", "@")) else s


def number(value):
    if isinstance(value, bool) or value in ("", None):
        return None
    try:
        n = float(value)
        return n if math.isfinite(n) and n >= 0 else None
    except (TypeError, ValueError):
        return None


def observed(value, now, max_age):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return None
        age = (now - dt).total_seconds() / 3600
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds") if 0 <= age <= max_age else None
    except (ValueError, TypeError, OverflowError):
        return None


def closet_name(d):
    # Rack/location only. Never substitute arbitrary cabled peer names.
    for field in ("rack", "location"):
        value = d.get(field)
        if isinstance(value, dict):
            value = value.get("name")
        if value:
            m = re.search(r"\b(MDF|IDF)\s*[-_ ]*([0-9]+(?:-[0-9]+)?)?\b", str(value), re.I)
            if m:
                return " ".join(x for x in (m.group(1).upper(), m.group(2)) if x)
            if field == "rack":
                return str(value).strip()
    return ""


def closet_key(name):
    parts = re.split(r"(\d+)", name)
    return (0 if name.startswith("MDF") else 1 if name.startswith("IDF") else 2,
            tuple((1, int(p)) if p.isdigit() else (0, p.casefold()) for p in parts))


def role_kind(d):
    role = (d.get("role") or "").lower()
    if PASSIVE.search(" ".join(str(d.get(k) or "") for k in ("name", "type", "role"))):
        return "excluded"
    if role in AP_ROLES:
        return "ap"
    if role in ENDPOINT_ROLES:
        return "endpoint"
    if role in CLOSET_ROLES:
        return "closet"
    if role.startswith("power") and "ups" in str(d.get("type") or "").lower():
        return "closet"
    return "excluded"


def load_evidence(path):
    if not path:
        return {}
    data = json.loads(Path(path).read_text())
    if not isinstance(data, list):
        raise ValueError("Register evidence must be a list")
    result = {}
    for row in data:
        key = str(row["device_id"])
        if key in result:
            raise ValueError("Duplicate device ID in register evidence")
        result[key] = row
    return result


def evidence_identity(d, row, macs):
    serial = str(row.get("serial") or "").strip().upper()
    mac = norm_mac(row.get("mac"))
    if serial and serial != str(d.get("serial") or "").strip().upper():
        return False
    if mac and mac not in macs:
        return False
    return bool(serial or mac)


def xiq_evidence(rows, devices, mac_by_id, now):
    """Only unique, noncontradictory serial/MAC matches; connection flag alone
    is reported as cloud status and not physical placement."""
    serial_index = defaultdict(list)
    mac_index = defaultdict(list)
    for d in devices:
        if d.get("serial"):
            serial_index[str(d["serial"]).strip().upper()].append(d)
        for mac in mac_by_id[str(d.get("id"))]:
            mac_index[mac].append(d)
    output = {}
    conflicted = set()
    for row in rows:
        if row.get("device_function") != "AP" or row.get("simulated"):
            continue
        serial = str(row.get("serial_number") or "").strip().upper()
        mac = norm_mac(row.get("mac_address"))
        matches = serial_index.get(serial, []) if serial else []
        mac_matches = mac_index.get(mac, []) if mac else []
        if len(matches) != 1 or (mac_matches and (len(mac_matches) != 1 or mac_matches[0]["id"] != matches[0]["id"])):
            continue
        d = matches[0]
        if mac and mac_by_id[str(d["id"])] and mac not in mac_by_id[str(d["id"])]:
            continue
        if role_kind(d) != "ap":
            continue
        key = str(d["id"])
        if key in output:
            conflicted.add(key)
        if not isinstance(row.get("connected"), bool):
            continue
        output[key] = {"connected": row["connected"],
                       "firmware": str(row.get("software_version") or row.get("firmware_version") or ""),
                       "date": now.isoformat(timespec="seconds")}
    return {k: v for k, v in output.items() if k not in conflicted}


def fetch_librenms_devices():
    url = os.environ.get("LIBRENMS_URL", "").rstrip("/")
    if not url.startswith("https://"):
        raise ValueError("LibreNMS register evidence requires HTTPS")
    response = requests.get(url + "/api/v0/devices",
                            headers={"X-Auth-Token": os.environ["LIBRENMS_API_TOKEN"]},
                            verify=os.environ.get("LIBRENMS_CA_BUNDLE") or True,
                            timeout=(10, 90), allow_redirects=False)
    if response.status_code != 200:
        raise ValueError("LibreNMS API returned non-success status")
    rows = response.json().get("devices")
    if not isinstance(rows, list):
        raise ValueError("LibreNMS devices response invalid")
    return rows


def librenms_evidence(rows, devices, now, max_age):
    """Fresh poll timestamp, unique serial and matching name/IP where available."""
    serials = defaultdict(list)
    for d in devices:
        if d.get("serial"):
            serials[str(d["serial"]).strip().upper()].append(d)
    by_id = defaultdict(list)
    tz_name = os.environ.get("REGISTER_LIBRENMS_TIMEZONE", "")
    for row in rows:
        serial = str(row.get("serial") or "").strip().upper()
        if not serial or serial in {"UNKNOWN", "N/A", "NONE"} or len(serials.get(serial, [])) != 1:
            continue
        d = serials[serial][0]
        host = str(row.get("sysName") or row.get("hostname") or "").split(".")[0].casefold()
        name = str(d.get("name") or "").split(".")[0].casefold()
        if not host or host != name:
            continue
        stamp = row.get("last_polled")
        if stamp and tz_name:
            try:
                dt = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    stamp = dt.replace(tzinfo=ZoneInfo(tz_name)).isoformat()
            except (ValueError, KeyError):
                continue
        date = observed(stamp, now, max_age)
        status = row.get("status")
        if date and status in (0, 1, "0", "1") and str(row.get("disabled", 0)) in ("0", "False"):
            by_id[str(d["id"])].append(("up" if str(status) == "1" else "down", "LibreNMS API — last poll", date))
    return {k: v[0] for k, v in by_id.items() if len(v) == 1}


def collect(nb, evidence, cloud, now, max_age, recorded=False, poll_rows=(), catalog=None):
    catalog = catalog or {}
    excluded_sites = {x.strip().casefold() for x in os.environ.get("REGISTER_EXCLUDED_SITES", "test-site").split(",") if x.strip()}
    mac_by_name = defaultdict(set)
    for mac, owners in nb.mac_owners.items():
        for name in owners:
            mac_by_name[name].add(mac)
    names = Counter(str(d.get("name") or "").casefold() for d in nb.devices)
    ids = Counter(str(d.get("id")) for d in nb.devices)
    serials = Counter(str(d.get("serial") or "").strip().upper() for d in nb.devices if d.get("serial"))
    mac_by_id = {str(d.get("id")): mac_by_name[d.get("name")] for d in nb.devices}
    cloud_by_id = xiq_evidence(cloud, nb.devices, mac_by_id, now)
    poll_by_id = librenms_evidence(poll_rows, nb.devices, now, max_age)
    groups = defaultdict(list)
    for d in nb.devices:
        key = str(d.get("id"))
        macs = mac_by_id[key]
        ev = evidence.get(key, {})
        identity_ok = bool(ev) and evidence_identity(d, ev, macs)
        obs = []
        if identity_ok:
            for item in ev.get("observations", []):
                date = observed(item.get("at"), now, max_age)
                source = str(item.get("source") or "").strip()
                if date and source and item.get("result") in ("up", "down"):
                    obs.append((item["result"], source, date))
        if key in poll_by_id:
            obs.append(poll_by_id[key])
        cloud_data = cloud_by_id.get(key)
        if cloud_data:
            obs.append(("up" if cloud_data["connected"] else "down", "ExtremeCloud IQ API — connection flag", cloud_data["date"]))
        up = [o for o in obs if o[0] == "up"]
        down = [o for o in obs if o[0] == "down"]
        # Independence is explicitly attested in the curated evidence input.
        independent = {str(o.get("independence_group") or "").strip() for o in ev.get("observations", [])
                       if identity_ok and o.get("result") == "down" and str(o.get("source") or "").strip()
                       and observed(o.get("at"), now, max_age)}
        independent.discard("")
        removed = (identity_ok and ev.get("disposition") == "removed" and
                   bool(str(ev.get("reason") or "").strip()) and len(independent) >= 2 and
                   len({o[1].casefold() for o in down}) >= 2 and not up)
        kind = role_kind(d)
        site = str(d.get("site") or "")
        closet = closet_name(d)
        cf = d.get("custom_fields") or {}
        power_source = cf.get("power_source") or d.get("power_source") or ""
        max_source = cf.get("max_power_source") or power_source
        ups_source = cf.get("ups_capacity_source") or power_source
        model_key = (str(d.get("mfr") or "").strip().casefold(), str(d.get("type") or "").strip().casefold())
        model = catalog.get(model_key, {})
        # Missing provenance means unknown, not zero. UPS nameplate is capacity.
        power = number(cf.get("power_w", d.get("power_w"))) if power_source else None
        max_power = number(cf.get("max_power_w", d.get("max_power_w"))) if max_source else None
        if max_power is None and model.get("source"):
            max_power = number(model.get("max_power_w"))
            if max_power is not None:
                max_source = model["source"]
        ups = "ups" in str(d.get("role") or "").lower() or "ups" in str(d.get("type") or "").lower()
        if ups:
            power = max_power = None
        status = "Recorded only" if recorded else "Unverified"
        reason = "No current identity-matched positive evidence"
        if not recorded:
            if up and down:
                status, reason = "Conflict", "Current positive and negative evidence disagree"
            elif removed:
                status, reason = "Removed (evidence)", str(ev["reason"])
            elif up:
                status, reason = "Live — verified", ""
            elif down:
                status, reason = "Not answering", "Negative observation; not proof of removal"
            elif cloud_data:
                status, reason = "Not answering", "XIQ reports not connected; not proof of removal"
        rating = number(cf.get("ups_capacity_w", d.get("ups_capacity_w"))) if ups and ups_source else None
        if ups and rating is None and model.get("source"):
            rating = number(model.get("ups_capacity_w"))
            if rating is not None:
                ups_source = model["source"]
        source_labels = [f"{label}: {source}" for label, source, value in (("Load", power_source, power), ("Max", max_source, max_power), ("UPS rating", ups_source, rating)) if source and value is not None]
        row = dict(d, site=site, closet=closet, kind=kind, macs=", ".join(fmt_mac(m) for m in sorted(macs)),
                   power_w=power, max_power_w=max_power, power_source="; ".join(source_labels),
                   eol=cf.get("end_of_life") or d.get("end_of_life") or (model.get("end_of_life") if model.get("source") else "") or "",
                   firmware=(cloud_data or {}).get("firmware") or cf.get("firmware") or "",
                   verification=status, evidence_date=max((o[2] for o in obs), default=""),
                   evidence_method="; ".join(sorted({o[1] for o in obs})), reason=reason,
                   ups_capacity_w=rating,
                   ups=ups)
        if not site or site.casefold() in excluded_sites or kind == "excluded":
            group = "Excluded"
            row["reason"] = "Non-register role, passive item, missing or excluded site"
        elif (not d.get("name") or names[str(d.get("name") or "").casefold()] != 1 or ids[key] != 1 or key == "None"
              or (d.get("serial") and serials[str(d["serial"]).strip().upper()] != 1)
              or any(len(nb.mac_owners.get(m, ())) != 1 for m in macs)):
            group = "Needs review"
            row["reason"] = "Missing or ambiguous device identity"
        elif not recorded and removed:
            group = "Removed"
        elif not recorded and status == "Not answering":
            group = "Not answering"
        elif not recorded and status != "Live — verified":
            group = "Needs review"
        elif kind == "closet" and not closet:
            group = "Needs review"
            row["reason"] = "No authoritative rack or MDF/IDF location"
        else:
            group = {"closet": "School", "ap": "Access Points", "endpoint": "Endpoints"}[kind]
        groups[group].append(row)
    return groups


def row_values(d):
    return [text(d.get("name")), text(d.get("role")), text(d.get("type")), text(d.get("serial")),
            text(d.get("ip")), text(d["macs"]), text(d["closet"]), d["power_w"], d["max_power_w"],
            text(d["eol"]), text(d["firmware"]), text(d["verification"]), text(d["evidence_date"]),
            text(d["evidence_method"]), text(d["power_source"]), text(d.get("id")), text(d["reason"]),
            d["ups_capacity_w"], text(d["site"])]


def style(ws, headers, widths):
    ws.freeze_panes = "A3"
    ws.sheet_view.showGridLines = False
    for cell in ws[1]:
        cell.fill = PatternFill("solid", fgColor="173B58")
        cell.font = Font(color="FFFFFF", bold=True, size=13)
    for cell in ws[2]:
        cell.fill = PatternFill("solid", fgColor="DCEAF4")
        cell.font = Font(color="173B58", bold=True)
        cell.alignment = Alignment(wrap_text=True, vertical="center")
    ws.row_dimensions[2].height = 32
    for i, width in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = width
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.orientation = "landscape"
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.print_title_rows = "1:2"
    for row in ws.iter_rows(min_row=3):
        for cell in row:
            if cell.value is not None:
                cell.alignment = Alignment(vertical="top", wrap_text=True)
        if headers == HEADERS and row[15].value is not None:
            for col in (8, 9, 18):
                ws.cell(row[0].row, col).number_format = '#,##0.0'


def add_table(wb, title, rows, note):
    ws = wb.create_sheet(title)
    ws.append([note])
    ws.append(HEADERS)
    for d in rows:
        ws.append(row_values(d))
    style(ws, HEADERS, WIDTHS)
    ws.auto_filter.ref = f"A2:S{ws.max_row}"
    return ws


def safe_sheet(wb, site):
    base = re.sub(r"[\\/*?:\[\]]", "_", site).strip("'")[:25] or "Site"
    title, i = base, 1
    reserved = {"summary", "mdf-idf overview", "access points", "endpoints", "not answering", "removed", "needs review", "excluded", "end of life", "sources"}
    while title.casefold() in reserved or title.casefold() in {n.casefold() for n in wb.sheetnames}:
        i += 1
        title = f"{base}-{i}"
    return title


def included_count_hint(groups):
    return len(groups["School"]) + len(groups["Access Points"])


def build_workbook(nb, groups, now, output, recorded=False, source_notes=()):
    if sum(map(len, groups.values())) != len(nb.devices):
        raise ValueError("Population partition does not reconcile")
    wb = Workbook()
    summary = wb.active
    summary.title = "Summary"
    overview = wb.create_sheet("MDF-IDF Overview")
    by_site = defaultdict(list)
    for d in groups["School"]:
        by_site[d["site"]].append(d)
    site_names = {s["slug"]: s["name"] for s in nb.sites}
    school_headers = ["Site", "School name", "Closet devices", "APs", "Endpoints", "Not answering",
                      "Removed", "Needs review", "Known closet load W", "Known closet max W",
                      "Unknown max power (gear)", "Closets"]
    summary.append(["Infrastructure register — " + ("recorded only" if recorded else "evidence-verified")])
    summary.append(school_headers)
    overview.append(["Closet power and UPS planning — incomplete ratings are not sizing approval"])
    overview.append(["Site", "Closet", "Gear count", "Known load W", "Known max W", "Unknown max ratings",
                     "Planning load W", "Installed UPS ratings sum W", "Sizing status"])
    included = {d["site"] for g in groups if g != "Excluded" for d in groups[g]}
    # Exclude empty and test sites from school pages; retain every excluded row separately.
    site_refs = {}
    for site in sorted(by_site):
        rows = by_site[site]
        ws = wb.create_sheet(safe_sheet(wb, site.upper()))
        ws.append([text(site_names.get(site, site)) + " — closet infrastructure"])
        ws.append(HEADERS)
        closets = defaultdict(list)
        for d in rows:
            closets[d["closet"]].append(d)
        subtotal_rows = []
        for closet in sorted(closets, key=closet_key):
            ws.append(["Closet: " + text(closet)])
            section = ws.max_row
            ws.cell(section, 1).font = Font(bold=True, color="173B58")
            start = section + 1
            members = sorted(closets[closet], key=lambda x: str(x.get("name") or "").casefold())
            for d in members:
                ws.append(row_values(d))
            end = ws.max_row
            ws.append(["Closet total", len(members), None, None, None, None, None,
                       f"=SUM(H{start}:H{end})", f"=SUM(I{start}:I{end})"])
            subtotal = ws.max_row
            subtotal_rows.append(subtotal)
            for cell in ws[subtotal]:
                cell.fill = PatternFill("solid", fgColor="E4EDF4")
                cell.font = Font(bold=True)
            r = overview.max_row + 1
            quoted = "'" + ws.title.replace("'", "''") + "'!"
            unknown = sum(d["max_power_w"] is None and not d["ups"] for d in members)
            capacities = [d["ups_capacity_w"] for d in members if d["ups"] and d["ups_capacity_w"] is not None]
            overview.append([text(site), text(closet), len(members), f"={quoted}H{subtotal}",
                             f"={quoted}I{subtotal}", unknown, f'=IF(F{r}=0,E{r}*(1+$K$3),"")' if any(not d["ups"] for d in members) else None,
                             sum(capacities) if capacities and len(capacities) == sum(d["ups"] for d in members) else None,
                             "Review: redundancy/runtime/circuit/PoE; capacity not assumed additive" if capacities else "UPS rating unknown"])
        style(ws, HEADERS, WIDTHS)
        site_refs[site] = (ws.title, subtotal_rows)
    overview["K2"] = "Planning headroom"
    overview["K3"] = 0.25
    overview["K3"].number_format = "0%"
    overview.column_dimensions["K"].width = 22
    for site in sorted(included):
        rows = by_site[site]
        title, subtotals = site_refs.get(site, ("", []))
        def total(col):
            return "=SUM(" + ",".join(f"'{title}'!{col}{i}" for i in subtotals) + ")" if subtotals else 0
        summary.append([text(site), text(site_names.get(site, site)), len(rows),
                        *[sum(d["site"] == site for d in groups[g]) for g in ("Access Points", "Endpoints", "Not answering", "Removed", "Needs review")],
                        total("H"), total("I"), sum(d["max_power_w"] is None and not d["ups"] for d in rows),
                        len(subtotals)])
    last = summary.max_row
    summary.append(["TOTAL", None] + [f"=SUM({get_column_letter(c)}3:{get_column_letter(c)}{last})" if last >= 3 else 0 for c in range(3, 13)])
    summary.append(["E-Rate register total (closet gear + APs)", len(groups["School"]) + len(groups["Access Points"])])
    summary.append(["Endpoint inventory (separate, not in E-Rate total)", len(groups["Endpoints"])])
    summary.append(["Raw NetBox population", len(nb.devices)])
    summary.append(["Excluded rows", len(groups["Excluded"])])
    summary.append(["Partition check", "PASS", "Every raw record assigned to exactly one population"])
    summary.append(["Power scope", "Known closet gear only; AP loads not added to switch loads; unknown ratings are not zero."])
    summary.append(["UPS planning", "25% editable headroom; validate redundancy, runtime, circuit loading and PoE accounting before procurement."])
    summary.append(["Power by closet / UPS sizing", "See detailed MDF-IDF Overview; values below link to that table."])
    summary.append(["Site", "Closet", "Gear count", "Known load W", "Known max W", "Unknown max ratings", "Planning load W"])
    for r in range(3, overview.max_row + 1):
        if overview.cell(r, 1).value is not None:
            summary.append([f"='MDF-IDF Overview'!{col}{r}" for col in "ABCDEFG"])
    style(summary, school_headers, [16, 33, 16, 13, 13, 18, 14, 16, 21, 21, 22, 14])
    style(overview, [], [16, 21, 15, 18, 18, 20, 20, 20, 65])
    for row in overview.iter_rows(min_row=3, max_col=8):
        for col in (4, 5, 7, 8):
            row[col - 1].number_format = '#,##0.0'
    for row in summary.iter_rows(min_row=3, max_row=last + 1, max_col=10):
        for col in (9, 10):
            row[col - 1].number_format = '#,##0.0'
    for group in ("Access Points", "Endpoints", "Not answering", "Removed", "Needs review", "Excluded"):
        add_table(wb, group, groups[group], group + " — separate from closet population")
    eol = [d for g in ("School", "Access Points", "Endpoints", "Not answering", "Needs review") for d in groups[g] if d["eol"]]
    add_table(wb, "End of Life", eol, "Recorded lifecycle dates/status only; missing is unknown")
    src = wb.create_sheet("Sources")
    src.append(["Evidence and limitations"])
    src.append(["Source", "Status / note"])
    src.append(["NetBox", nb.mode + " — recorded identity and placement, not live proof"])
    if not recorded and not included_count_hint(groups):
        src.append(["Coverage warning", "No verified closet devices or APs. Configure current evidence sources; this is not a complete register."])
    src.append(["Generated UTC", now.isoformat(timespec="seconds")])
    for name, note in source_notes:
        src.append([text(name), text(note)])
    src.append(["Power", "NetBox power_w/max_power_w/ups_capacity_w plus source fields; optional exact model catalog ratings. Verify measurement scope."])
    src.append(["Removal", "Explicit disposition + written reason + two distinct independent negative sources + no current positive evidence."])
    style(src, [], [28, 100])
    # Validate group cardinality before publishing; no raw records silently disappear.
    out = Path(output)
    tmp = out.with_suffix(".tmp.xlsx")
    wb.save(tmp)
    os.replace(tmp, out)
    included_count = sum(len(groups[g]) for g in ("School", "Access Points"))
    sidecar = {"register_schema": 1, "mode": "recorded" if recorded else "verified",
               "devices": included_count, "raw_devices": len(nb.devices), "site_sheets": len(site_refs),
               "closets": sum(len(x[1]) for x in site_refs.values()),
               "population": {g: len(groups[g]) for g in ("School", "Access Points", "Endpoints", "Not answering", "Removed", "Needs review", "Excluded")},
               "names": [d.get("name") for g in ("School", "Access Points") for d in groups[g]],
               "per_role": dict(Counter(d.get("role") for g in ("School", "Access Points") for d in groups[g]))}
    Path(str(out) + ".json").write_text(json.dumps(sidecar, indent=2))
    return sidecar


def load_catalog(path):
    if not path:
        return {}
    rows = json.loads(Path(path).read_text())
    if not isinstance(rows, list):
        raise ValueError("Model catalog must be a list")
    catalog = {}
    for row in rows:
        key = (str(row.get("manufacturer") or "").strip().casefold(), str(row.get("model") or "").strip().casefold())
        if not all(key) or not str(row.get("source") or "").strip() or key in catalog:
            raise ValueError("Model catalog requires unique manufacturer/model and source")
        catalog[key] = row
    return catalog


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--recorded", action="store_true")
    args = parser.parse_args()
    log = setup_logging("erate_register")
    now = datetime.now(timezone.utc)
    max_age = float(os.environ.get("REGISTER_EVIDENCE_MAX_AGE_HOURS", "24"))
    if not 0 < max_age <= 8760:
        raise ValueError("REGISTER_EVIDENCE_MAX_AGE_HOURS invalid")
    nb = NetBox(apply=False, logger=log)
    evidence = load_evidence(os.environ.get("REGISTER_EVIDENCE_FILE", "")) if not args.recorded else {}
    notes = [("Curated evidence", f"{len(evidence)} identity-keyed records; max age {max_age} hours")]
    cloud = []
    token = os.environ.get("XIQ_API_TOKEN", "").strip()
    if token and not args.recorded:
        try:
            cloud = list_devices(token)
            notes.append(("ExtremeCloud IQ", f"API enumeration succeeded: {len(cloud)} devices; connection status as returned"))
        except Exception:
            notes.append(("ExtremeCloud IQ", "BLOCKED — API enumeration failed; no cloud proof used"))
    else:
        notes.append(("ExtremeCloud IQ", "Not queried — recorded mode or token not configured"))
    polls = []
    if not args.recorded and os.environ.get("LIBRENMS_API_TOKEN"):
        try:
            polls = fetch_librenms_devices()
            notes.append(("LibreNMS", f"API inventory fetched: {len(polls)} records; current status requires fresh identity-matched poll"))
        except Exception:
            notes.append(("LibreNMS", "BLOCKED — API device inventory unavailable"))
    else:
        notes.append(("LibreNMS", "Not queried — recorded mode or token not configured"))
    catalog = load_catalog(os.environ.get("REGISTER_MODEL_CATALOG", ""))
    notes.append(("Model catalog", f"{len(catalog)} exact manufacturer/model entries; ratings only, never inferred measured load"))
    groups = collect(nb, evidence, cloud, now, max_age, args.recorded, polls, catalog)
    result = build_workbook(nb, groups, now, args.output, args.recorded, notes)
    log.info("wrote %s (%d site sheets, %d devices)", args.output, result["site_sheets"], result["devices"])
    if not args.recorded:
        print("VERIFIED live: %d | differences: %d | site sheets: %d" %
              (result["devices"], sum(result["population"][g] for g in ("Not answering", "Removed", "Needs review")), result["site_sheets"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
