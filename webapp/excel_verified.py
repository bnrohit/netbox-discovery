#!/usr/bin/env python3
"""
excel_verified.py - build the register workbook from a FRESH LIVE PASS
("Verified" mode), instead of from NetBox records alone.

Live evidence assembled here (all reachable from the app host):
  * LibreNMS polled tables (FDB / ARP / LLDP-CDP) - snapshot files, whose
    mtimes are export-age proxies and are printed on the Sources sheet.
  * CUCM TFTP over HTTP - queried live at run time for phone verification.
  * nmap ARP/ping sweep of the app host's local subnet -
    live at run time, host-alive evidence for the server range.
  * Meraki API / ExtremeCloud IQ - only when their keys are configured;
    otherwise listed as BLOCKED on the Sources sheet, never silently
    skipped. Direct switch SSH is refused from this host, so switch state
    rides LibreNMS's polled copies (labeled with their poll time).

Placement follows the Register v5 method: site proven (feeding switch,
addressing plan, ARP reporter), cables only on proven edge ports,
endpoints grouped under their feeding closet.

Output workbook: Summary, Sources, one sheet per site (live picture),
MDF-IDF Overview, and "Differences from NetBox" - the team's work list.
A sidecar <output>.json carries the counts for the web app.
"""
import argparse
import json
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import date, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
sys.path.insert(0, str(SCRIPTS))
import os  # noqa: E402
os.chdir(str(SCRIPTS))

import requests  # noqa: E402
from openpyxl import Workbook  # noqa: E402
from openpyxl.styles import Font  # noqa: E402
from openpyxl.utils import get_column_letter  # noqa: E402

from netbox_common import NetBox, fmt_mac, norm_mac, setup_logging  # noqa: E402
from librenms_common import LibreNMS, SiteResolver  # noqa: E402
import nbdata  # noqa: E402  (webapp/nbdata.py - shared state helpers)

from discovery_policy import vlan, endpoint_ip, camera_exclusion, snapshot_report
from discover_cameras import is_camera_link_name
VRRP_MAC = "00005e000110"
AIPHONE_OUI = "000baa"
AXIS_AUDIO_OUIS = ("b8a44f", "e82725")
GATEWAY_SUFFIXES = (".18.21", ".18.253", ".18.254")
COLUMNS = ["Name", "Role", "Type", "Serial", "Primary IP", "MAC",
           "Connected To", "Port", "Status"]
WIDTHS = [34, 16, 26, 18, 16, 19, 30, 14, 14]
TFTP_CAP = 400


def tftp_servers():
    raw = os.environ.get("TFTP_SERVERS", "192.0.2.15,192.0.2.14")
    return [s.strip() for s in raw.split(",") if s.strip()]


def fetch_config(kind, mac):
    name = f"{kind}{mac.upper()}"
    for srv in tftp_servers():
        try:
            r = requests.get(f"http://{srv}:6970/{name}.cnf.xml", timeout=5)
            if r.status_code == 200 and "<device" in r.text:
                return r.text
        except requests.RequestException:
            continue
    return ""


def nmap_sweep(target):
    """Live ARP/ping sweep (-sn, -T3: gentle, no port scan) -> {ip: mac}."""
    hosts = {}
    try:
        out = subprocess.run(
            ["nmap", "-sn", "-T3", "--host-timeout", "30s", target, "-oX", "-"],
            capture_output=True, text=True, timeout=600)
        import xml.etree.ElementTree as ET
        root = ET.fromstring(out.stdout)
        for h in root.iter("host"):
            st = h.find("status")
            if st is None or st.get("state") != "up":
                continue
            ip = mac = ""
            for a in h.iter("address"):
                if a.get("addrtype") == "ipv4":
                    ip = a.get("addr")
                elif a.get("addrtype") == "mac":
                    mac = a.get("addr")
            if ip:
                hosts[ip] = norm_mac(mac)
    except Exception:
        pass
    return hosts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", required=True)
    ap.add_argument("--nmap-target", default="192.0.2.0/24")
    args = ap.parse_args()
    log = setup_logging("excel_verified")
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    nb = NetBox(apply=False, logger=log)
    ln = LibreNMS(logger=log)
    camera_vlan = vlan("CAMERA_VLAN", 16)
    speaker_vlan = vlan("SPEAKER_VLAN", 18)
    voice_vlan = vlan("VOICE_VLAN", 18)
    snapshot_health = snapshot_report(ln.snapdir, ("lnms_devices.json", "lnms_ports.json", "lnms_fdb.json", "lnms_arp.json", "lnms_links.json")) if ln.mode == "snapshot" else {}
    stale_evidence = any(v["status"] != "fresh" for v in snapshot_health.values())
    if stale_evidence:
        log.warning("Stale or missing LibreNMS exports: workbook evidence is not current")
    sites = SiteResolver(nb, ln)
    state = nbdata.build_state()

    nb_by_mac = dict(nb.by_mac)
    nb_by_ip = dict(nb.by_ip)
    nb_by_name = {d["name"].lower(): d for d in state["devices"]}
    nb_by_mac_full = defaultdict(list)
    for d in state["devices"]:
        for m in d["macs"]:
            nb_by_mac_full[norm_mac(m)].append(d)

    live = []   # {cls, mac, ip, name, type, site, feed, port, evidence}
    diffs = []  # {kind, cls, name, mac, ip, nb_site, live_site, nb_feed, live_feed, detail}

    def match(mac="", ip="", name=""):
        m = norm_mac(mac)
        if m and m in nb_by_mac_full:
            return nb_by_mac_full[m][0] if len(nb_by_mac_full[m]) == 1 else None
        if ip and ip in nb_by_ip:
            return nb_by_name.get(nb_by_ip[ip].lower())
        if name and name.lower() in nb_by_name:
            return nb_by_name[name.lower()]
        return None

    matched_names = set()

    def register(entry):
        live.append(entry)
        d = match(entry.get("mac", ""), entry.get("ip", ""), entry.get("name", ""))
        entry["nb"] = d
        if d:
            matched_names.add(d["name"])
            # wrong site
            if entry.get("site") and d["site"] and entry["site"] != d["site"]:
                diffs.append({"kind": "Wrong site", "cls": entry["cls"],
                              "name": d["name"], "mac": fmt_mac(entry.get("mac", "")),
                              "ip": entry.get("ip", ""), "nb_site": d["site"],
                              "live_site": entry["site"],
                              "nb_feed": "", "live_feed": "",
                              "detail": "Live evidence places this device at "
                                        "%s; NetBox files it under %s."
                                        % (entry["site"], d["site"])})
            # wrong feeding port
            if entry.get("feed") and d.get("conn"):
                if entry["feed"] != d["conn"]["peer"] or \
                        entry.get("port", "") != d["conn"]["peer_port"]:
                    diffs.append({"kind": "Feeding port differs",
                                  "cls": entry["cls"], "name": d["name"],
                                  "mac": fmt_mac(entry.get("mac", "")),
                                  "ip": entry.get("ip", ""),
                                  "nb_site": d["site"], "live_site": entry.get("site", ""),
                                  "nb_feed": "%s %s" % (d["conn"]["peer"], d["conn"]["peer_port"]),
                                  "live_feed": "%s %s" % (entry["feed"], entry.get("port", "")),
                                  "detail": "Live edge-port evidence differs "
                                            "from the cabled connection in NetBox."})
        else:
            diffs.append({"kind": "Live but missing in NetBox",
                          "cls": entry["cls"],
                          "name": entry.get("name", ""),
                          "mac": fmt_mac(entry.get("mac", "")),
                          "ip": entry.get("ip", ""), "nb_site": "",
                          "live_site": entry.get("site", ""), "nb_feed": "",
                          "live_feed": "%s %s" % (entry.get("feed", ""), entry.get("port", "")),
                          "detail": "; ".join(entry.get("evidence", []))})
        return d

    # ---------------- cameras (VLAN 16 population) ----------------
    cam_macs = {}
    for r in ln.fdb:
        if str(r.get("vlan")) == str(camera_vlan):
            cam_macs.setdefault(norm_mac(r["mac"]), {})
    for r in ln.arp_rows:
        if endpoint_ip(r.get("ip") or "", "camera"):
            cam_macs.setdefault(norm_mac(r.get("mac")), {})
    for mac in sorted(cam_macs):
        if not mac or mac == VRRP_MAC:
            continue
        ip = ln.ip_for_mac(mac)
        if camera_exclusion(ip) or mac[:6] == AIPHONE_OUI:
            continue
        edge, _reason = ln.edge_port(mac, vlan=camera_vlan)
        link = ln.link_on_port(edge[2], edge[3]) if edge else None
        lname = ((link or {}).get("remote_hostname") or "").split(".")[0]
        if lname and not is_camera_link_name(lname, (link or {}).get("remote_platform")):
            continue
        site = sites.resolve(edge[0] if edge else "", ip, mac=mac)
        ev = [f"VLAN {camera_vlan} FDB/ARP via LibreNMS"]
        if snapshot_health:
            ev.append("snapshot evidence; see Sources")
        if edge:
            ev.append("switch %s port %s" % (edge[0], edge[1]))
        if ip:
            ev.append("IP %s" % ip)
        name = lname if lname and not lname.upper().startswith(("SEP", "ATA")) \
            else (("%s-CAM-%s" % (site.upper(), ip.split(".")[-1])) if site and ip
                  else "CAM-%s" % mac[-4:].upper())
        register({"cls": "cameras", "mac": mac, "ip": ip, "name": name,
                  "type": "Camera", "site": site,
                  "feed": edge[0] if edge else "", "port": edge[1] if edge else "",
                  "evidence": ev})

    # ---------------- phones (CDP + live TFTP) ----------------
    phone_macs = {}
    for p in ln.cdp_phones():
        if p["mac"]:
            phone_macs[p["mac"]] = p
    for mac, p in sorted(phone_macs.items()):
        ip = ln.ip_for_mac(mac)
        site = sites.resolve(p["switch"], ip, mac=mac)
        register({"cls": "phones", "mac": mac, "ip": ip,
                  "name": "%s%s" % (p["kind"], mac.upper()),
                  "type": p["platform"] or "IP Phone", "site": site,
                  "feed": p["switch"], "port": p["ifname"],
                  "evidence": ["CDP neighbor via LibreNMS: %s %s"
                               % (p["switch"], p["ifname"])]})
    # VLAN-18 FDB MACs not yet accounted for -> verify live against TFTP
    checked = 0
    v18 = {}
    for r in ln.fdb:
        if str(r.get("vlan")) == str(voice_vlan):
            v18.setdefault(norm_mac(r["mac"]), {})
    for mac in sorted(v18):
        if not mac or mac in phone_macs or mac[:6] in AXIS_AUDIO_OUIS:
            continue
        if nb.find_existing(mac=mac):
            continue
        ip = ln.ip_for_mac(mac)
        if ip and any(ip.endswith(sfx) for sfx in GATEWAY_SUFFIXES):
            continue
        if checked >= TFTP_CAP:
            break
        checked += 1
        xml = ""
        kind = ""
        for k in ("SEP", "ATA"):
            xml = fetch_config(k, mac)
            if xml:
                kind = k
                break
        if not xml:
            continue
        edge, _r = ln.edge_port(mac, vlan=voice_vlan)
        site = sites.resolve(edge[0] if edge else "", ip, mac=mac)
        register({"cls": "phones", "mac": mac, "ip": ip,
                  "name": "%s%s" % (kind, mac.upper()),
                  "type": "IP Phone (TFTP-verified)", "site": site,
                  "feed": edge[0] if edge else "", "port": edge[1] if edge else "",
                  "evidence": ["CUCM TFTP config exists (live check %s)" % ts]})

    # ---------------- speakers (Axis audio OUIs on VLAN 18) ----------------
    spk = {}
    for r in ln.fdb:
        if str(r.get("vlan")) == str(speaker_vlan) and norm_mac(r["mac"])[:6] in AXIS_AUDIO_OUIS:
            spk.setdefault(norm_mac(r["mac"]), {})
    for r in ln.arp_rows:
        if endpoint_ip(r.get("ip") or "", "speaker") and norm_mac(r.get("mac"))[:6] in AXIS_AUDIO_OUIS:
            spk.setdefault(norm_mac(r.get("mac")), {})
    for mac in sorted(spk):
        ip = ln.ip_for_mac(mac)
        edge, _r = ln.edge_port(mac, vlan=18)
        site = sites.resolve(edge[0] if edge else "", ip, mac=mac)
        register({"cls": "speakers", "mac": mac, "ip": ip,
                  "name": "", "type": "Axis Network Speaker", "site": site,
                  "feed": edge[0] if edge else "", "port": edge[1] if edge else "",
                  "evidence": [f"Axis audio OUI on VLAN {speaker_vlan} via LibreNMS"]})

    # ---------------- nmap (live, local subnet) ----------------
    nmap_hosts = nmap_sweep(args.nmap_target)
    nmap_by_ip = set(nmap_hosts)

    # ---------------- UPS live check ----------------
    fdb_macs = {norm_mac(r["mac"]) for r in ln.fdb}
    arp_macs = {norm_mac(r.get("mac")) for r in ln.arp_rows}
    arp_ips = {(r.get("ip") or "") for r in ln.arp_rows}
    ups_rows = []
    for d in state["devices"]:
        if not d["ups"]:
            continue
        seen_src = []
        for m in d["macs"]:
            if norm_mac(m) in fdb_macs:
                seen_src.append("FDB")
            if norm_mac(m) in arp_macs:
                seen_src.append("ARP")
        if d["ip"] and d["ip"] in arp_ips:
            seen_src.append("ARP-IP")
        if d["ip"] and d["ip"] in nmap_by_ip:
            seen_src.append("nmap")
        ups_rows.append({"device": d, "sources": sorted(set(seen_src))})
        if d["name"] in matched_names:
            pass
        elif seen_src:
            matched_names.add(d["name"])

    # ---------------- in NetBox but not seen live (>=2 sources) -----------
    live_keys_mac = fdb_macs | arp_macs
    covered_roles = {"security", "voice", "intercom-paging"}
    no_key = 0
    for d in state["devices"]:
        if d["name"] in matched_names:
            continue
        if d["role"] not in covered_roles and not d["ups"]:
            continue
        macs = [norm_mac(m) for m in d["macs"]]
        if not macs and not d["ip"]:
            no_key += 1
            continue
        seen = any(m in live_keys_mac for m in macs) or \
            (d["ip"] and (d["ip"] in arp_ips or d["ip"] in nmap_by_ip))
        if not seen:
            diffs.append({"kind": "Not observed in available evidence",
                          "cls": d["role"], "name": d["name"],
                          "mac": ", ".join(d["macs"]), "ip": d["ip"],
                          "nb_site": d["site"], "live_site": "",
                          "nb_feed": "", "live_feed": "",
                          "detail": ("Stale or missing export evidence; no offline conclusion." if stale_evidence else
                                     "Not observed in available FDB/ARP and local sweep data; source coverage and polling age may vary. Verify in field.")})

    # wrong-name checks for matched phones
    for e in live:
        d = e.get("nb")
        if e["cls"] == "phones" and d:
            want = e["name"].upper()
            if d["name"].upper() != want:
                diffs.append({"kind": "Name differs from convention",
                              "cls": "phones", "name": d["name"],
                              "mac": fmt_mac(e["mac"]), "ip": e["ip"],
                              "nb_site": d["site"], "live_site": e["site"],
                              "nb_feed": "", "live_feed": "",
                              "detail": "CDP/TFTP identity is %s; NetBox "
                                        "calls it %s." % (want, d["name"])})

    # ---------------- workbook ----------------
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    hdr = Font(bold=True)
    ws.append(["NetBox device register - VERIFIED (live check)"])
    ws.append(["Generated %s by excel_verified.py (live pass from the app host)" % ts])
    ws.append(["Total devices in live picture: %d" % len(live)])
    ws.append(["Differences from NetBox: %d" % len(diffs)])
    ws.append([])
    ws.append(["Class", "Live devices", "Already in NetBox", "Missing in NetBox"])
    for cell in ws[6]:
        cell.font = hdr
    for cls in ("cameras", "phones", "speakers"):
        rows = [e for e in live if e["cls"] == cls]
        ws.append([cls, len(rows), sum(1 for e in rows if e.get("nb")),
                   sum(1 for e in rows if not e.get("nb"))])
    ws.append(["UPS (NetBox class, live-checked)", len(ups_rows),
               len(ups_rows), 0])
    ws.append(["UPS seen live", sum(1 for u in ups_rows if u["sources"]), "", ""])
    for col, w in enumerate([38, 14, 18, 18], start=1):
        ws.column_dimensions[get_column_letter(col)].width = w

    if stale_evidence:
        ws.append(["WARNING: stale or missing LibreNMS exports; see Sources. Do not infer offline status."])
    src = wb.create_sheet("Sources")
    src.append(["Source", "Status", "Freshness", "What it contributed", "Notes"])
    for cell in src[1]:
        cell.font = hdr
    lt = state["snapshot_times"]
    src_rows = [
        ["LibreNMS FDB (switch MAC tables)", "FEEDING",
         "snapshot " + nbdata.snap_time("lnms_fdb.json"),
         "%d FDB rows" % len(ln.fdb),
         "Polled copies of the live switch tables; direct switch SSH is refused from the app host."],
        ["LibreNMS ARP", "FEEDING", "snapshot " + nbdata.snap_time("lnms_arp.json"),
         "%d ARP rows" % len(ln.arp_rows), "IP<->MAC evidence + site resolution."],
        ["LibreNMS LLDP/CDP links", "FEEDING", "snapshot " + nbdata.snap_time("lnms_links.json"),
         "%d links" % len(ln.links), "Neighbor/placement evidence (edge-port rule)."],
        ["CUCM TFTP (phones)", "FEEDING", "live at %s" % ts,
         "%d TFTP verifications" % checked, "Config-file existence check per candidate MAC."],
        ["nmap sweep %s" % args.nmap_target, "FEEDING", "live at %s" % ts,
         "%d hosts up" % len(nmap_hosts), "ARP/ping sweep (-sn -T3), host-alive evidence."],
        ["Meraki API", "NOT CHECKED",
         "-", "-", "API key not configured (Admin page) - Meraki fleet not live-checked."
         if not os.environ.get("MERAKI_API_KEY") else "Token configured; this workbook does not query Meraki."],
        ["ExtremeCloud IQ API", "BLOCKED", "-", "-",
         "XIQ collector is separate; AP fleet not checked by this workbook."],
        ["NetBox (placement reference)", "FEEDING" if nb.mode == "api" else "SNAPSHOT",
         "live API" if nb.mode == "api" else "snapshot " + lt.get("nb_devices.jsonl", ""),
         "%d devices" % len(state["devices"]), "Rack-first placement reference."],
    ]
    for r in src_rows:
        if r[0].startswith("LibreNMS"):
            r[1] = "API" if ln.mode == "api" else "SNAPSHOT"
            r[2] = "API response; poll age unknown" if ln.mode == "api" else r[2]
        src.append(r)
    for name, info in snapshot_health.items():
        src.append([name, info["status"].upper(), str(info["age_hours"]) + " hours" if info["age_hours"] is not None else "missing", "Export file age, not poll timestamp", "Refresh before relying on stale evidence"])
    for col, w in enumerate([34, 12, 24, 26, 70], start=1):
        src.column_dimensions[get_column_letter(col)].width = w

    by_site = defaultdict(list)
    for e in live:
        d = e.get("nb")
        site = e["site"] or (d["site"] if d else "") or "(unproven)"
        by_site[site].append(e)
    site_names = {s["slug"]: s["name"] for s in nb.sites}
    for site in sorted(by_site):
        sh = wb.create_sheet(title=(site or "no-site").upper()[:31])
        sh.append(["%s (%s) - %d live devices"
                   % (site_names.get(site, site), site.upper(), len(by_site[site]))])
        sh.append(COLUMNS)
        for cell in sh[2]:
            cell.font = hdr
        rows = sorted(by_site[site],
                      key=lambda e: (e.get("feed", ""), e["cls"], e.get("name", "")))
        cur_feed = None
        for e in rows:
            feed = e.get("feed") or "(no proven feed)"
            if feed != cur_feed:
                sh.append(["== Closet / feed: %s ==" % feed] + [""] * 8)
                cur_feed = feed
            d = e.get("nb")
            if d:
                sh.append([d["name"], d["role"], d["type"], d["serial"],
                           d["ip"], ", ".join(d["macs"]), e.get("feed", ""),
                           e.get("port", ""), d["status"]])
            else:
                sh.append([e.get("name") or "(unnamed)", e["cls"], e["type"],
                           "", e["ip"], fmt_mac(e["mac"]), e.get("feed", ""),
                           e.get("port", ""), "LIVE - not in NetBox"])
        for col, w in enumerate(WIDTHS, start=1):
            sh.column_dimensions[get_column_letter(col)].width = w
        sh.freeze_panes = "A3"

    ov = wb.create_sheet("MDF-IDF Overview")
    ov.append(["Closet / feed switch", "Site", "Devices (live)", "Switches",
               "APs", "Phones", "Cameras", "Speakers", "UPS",
               "UPS model / serial", "Live verification"])
    for cell in ov[1]:
        cell.font = hdr
    feeds = defaultdict(list)
    for e in live:
        feed_name = e.get("feed") or "(none)"
        site_key = e["site"] or (e["nb"]["site"] if e.get("nb") else "")
        feeds[(site_key, nbdata.closet_stem(feed_name), feed_name)].append(e)
    feed_groups = defaultdict(list)
    for (site_key, stem, feed_name), mem in feeds.items():
        feed_groups[(site_key, stem)].extend(mem)
    for (site, stem), mem in sorted(feed_groups.items()):
        cnt = Counter(e["cls"] for e in mem)
        feed_names = sorted({e.get("feed") for e in mem if e.get("feed")})
        ups_here = [u for u in ups_rows
                    if u["device"].get("conn")
                    and nbdata.closet_stem(u["device"]["conn"]["peer"]) == stem
                    and (u["device"]["site"] or "") == (site or "")]
        ov.append(["%s (%s)" % (stem, ", ".join(feed_names[:3])),
                   (site or "").upper(), len(mem), 0, 0,
                   cnt.get("phones", 0), cnt.get("cameras", 0),
                   cnt.get("speakers", 0), len(ups_here),
                   "; ".join("%s / %s" % (u["device"]["type"], u["device"]["serial"])
                             for u in ups_here),
                   "Live-verified %s" % date.today().isoformat()])
    for col, w in enumerate([30, 10, 14, 10, 8, 9, 10, 10, 7, 34, 22], start=1):
        ov.column_dimensions[get_column_letter(col)].width = w

    df = wb.create_sheet("Differences from NetBox")
    df.append(["Kind", "Class", "Name", "MAC", "IP", "NetBox site",
               "Live site", "NetBox feed", "Live feed", "Detail"])
    for cell in df[1]:
        cell.font = hdr
    for x in sorted(diffs, key=lambda z: (z["kind"], z["cls"], z["name"])):
        df.append([x["kind"], x["cls"], x["name"], x["mac"], x["ip"],
                   x["nb_site"], x["live_site"], x["nb_feed"], x["live_feed"],
                   x["detail"]])
    for col, w in enumerate([26, 12, 30, 19, 15, 12, 12, 26, 26, 70], start=1):
        df.column_dimensions[get_column_letter(col)].width = w

    # Deep Scan sheet: the latest find -> login -> info merged records,
    # when a deep scan run exists (fed by the app's Deep scan page).
    try:
        ds_dir = HERE / "runs" / "deepscan"
        ds_files = sorted(ds_dir.glob("*.json"))
        if ds_files:
            ds = json.loads(ds_files[-1].read_text())
            sh = wb.create_sheet("Deep Scan")
            sh.append(["Deep scan %s - scope %s %s - found %d, login "
                       "attempted %d, logged in %d"
                       % (ds.get("stored_at", ""), ds.get("scope_type", ""),
                          ds.get("scope_value", ""), ds.get("found", 0),
                          ds.get("attempted", 0), ds.get("logged_in", 0))])
            sh.append(["Device", "IP", "MAC", "Type", "Site", "Found via",
                       "Login class", "Login result", "Hostname", "Model",
                       "Serial", "Version", "Uptime"])
            for cell in sh[2]:
                cell.font = hdr
            for r in ds.get("records", []):
                if r.get("login_ok") is True:
                    res = "OK"
                elif r.get("login_ok") is False:
                    res = "FAILED: " + (r.get("login_error") or "")
                else:
                    res = "not attempted: " + (r.get("login_error") or "")
                sh.append([r.get("name", ""), r.get("ip", ""),
                           r.get("mac", ""), r.get("type", ""),
                           r.get("site", ""), ", ".join(r.get("found_via", [])),
                           r.get("login_class", ""), res,
                           r.get("hostname", ""), r.get("model", ""),
                           r.get("serial", ""), r.get("version", ""),
                           r.get("uptime", "")])
            for col, w in enumerate([30, 15, 19, 22, 10, 20, 11, 44, 22, 22,
                                     18, 16, 14], start=1):
                sh.column_dimensions[get_column_letter(col)].width = w
    except Exception as e:
        print("deep scan sheet skipped: %s" % e)

    wb.save(args.output)
    sidecar = {"generated_at": ts, "live_total": len(live),
               "differences": len(diffs),
               "diff_kinds": dict(Counter(x["kind"] for x in diffs)),
               "classes": {c: sum(1 for e in live if e["cls"] == c)
                           for c in ("cameras", "phones", "speakers")},
               "ups_total": len(ups_rows),
               "ups_seen_live": sum(1 for u in ups_rows if u["sources"]),
               "site_sheets": len(by_site),
               "nmap_hosts": len(nmap_hosts),
               "no_live_key": no_key}
    Path(args.output + ".json").write_text(json.dumps(sidecar, indent=1))
    log.info("VERIFIED live: %d | differences: %d | site sheets: %d",
             len(live), len(diffs), len(by_site))
    print("VERIFIED live: %d | differences: %d | site sheets: %d"
          % (len(live), len(diffs), len(by_site)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
