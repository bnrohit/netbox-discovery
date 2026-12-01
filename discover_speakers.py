#!/usr/bin/env python3
"""
discover_speakers.py - find Axis network speakers / paging endpoints that are
on the wire but not yet in NetBox, and (with --apply) add them.

How it works (from a VLAN 18 purity analysis):
  * The Axis IP paging fleet (C1210-E / C1211-E ceiling speakers,
    C1310-E horn speakers, C6110 paging consoles) rides the voice VLAN 18
    by design (SIP paging). On the wire they are the MACs with Axis audio
    OUIs B8:A4:4F and E8:27:25, and LLDP names the exact model where the
    neighbor table has it.
  * Feeding switch + port come from the LLDP/CDP neighbor record when
    present, else the strict FDB edge-port rule.
  * Dedupe is by MAC against everything already in NetBox.

Default is --dry-run. --apply needs NETBOX_API_TOKEN. See README.md.
"""

import argparse
import sys
from datetime import date

from netbox_common import (NetBox, RunBook, add_common_args, fail_and_exit,
                           fmt_mac, norm_mac, setup_logging)
from librenms_common import LibreNMS, SiteResolver
from discovery_policy import vlan, endpoint_ip, require_fresh_snapshot

AXIS_AUDIO_OUIS = ("b8a44f", "e82725")
MODEL_MAP = (
    ("C1210", "Axis Speaker C1210-E"),
    ("C1211", "Axis Speaker C1211-E"),
    ("C1310", "Axis Speaker C1310-E"),
    ("C6110", "Axis Paging Console C6110"),
)
DEFAULT_TYPE = "Axis Network Speaker"


def model_from(text):
    t = (text or "").upper()
    for token, model in MODEL_MAP:
        if token in t:
            return model
    return DEFAULT_TYPE


def main():
    ap = argparse.ArgumentParser(description="Discover Axis network speakers and add new ones to NetBox.")
    add_common_args(ap)
    args = ap.parse_args()
    log = setup_logging("discover_speakers")
    try:
        nb = NetBox(apply=args.apply, logger=log)
        lnms = LibreNMS(logger=log)
        speaker_vlan = vlan("SPEAKER_VLAN", 18)
        if args.apply:
            require_fresh_snapshot(lnms, ("lnms_devices.json", "lnms_ports.json", "lnms_fdb.json", "lnms_arp.json", "lnms_links.json"))
    except Exception as e:
        fail_and_exit(log, str(e))
    if args.apply and nb.mode != "api":
        fail_and_exit(log, "--apply needs NETBOX_API_TOKEN (snapshot mode is read-only). See README.")
    log.info("NetBox mode: %s | LibreNMS mode: %s", nb.mode, lnms.mode)
    sites = SiteResolver(nb, lnms)
    book = RunBook(log, args.apply, nb.mode)
    today = date.today().isoformat()

    # candidates by MAC: OUI match on VLAN 18 (FDB or ARP)
    macs = set()
    for r in lnms.fdb:
        m = norm_mac(r["mac"])
        if str(r.get("vlan")) == str(speaker_vlan) and m[:6] in AXIS_AUDIO_OUIS:
            macs.add(m)
    for r in lnms.arp_rows:
        m = norm_mac(r.get("mac"))
        if endpoint_ip(r.get("ip") or "", "speaker") and m[:6] in AXIS_AUDIO_OUIS:
            macs.add(m)
    # LLDP-named Axis audio endpoints: join the neighbor record to the MAC
    # learned on the same switch port
    link_info = {}   # mac -> (remote_hostname, remote_platform, switch, ifname)
    fdb_by_port = {}
    for r in lnms.fdb:
        if str(r.get("vlan")) != str(speaker_vlan):
            continue
        fdb_by_port.setdefault((int(r["device_id"]), int(r["port_id"])), set()).add(norm_mac(r["mac"]))
    for lk in lnms.lldp_neighbors():
        text = f"{lk['remote_hostname']} {lk['remote_platform']}".upper()
        if "AXIS" in text and any(tok in text for tok, _ in MODEL_MAP):
            for m in fdb_by_port.get((lk["device_id"], lk["port_id"]), set()):
                if m[:6] in AXIS_AUDIO_OUIS:
                    link_info[m] = (lk["remote_hostname"], lk["remote_platform"], lk["switch"], lk["ifname"])
                    macs.add(m)

    for mac in sorted(macs):
        if not mac:
            continue
        book.seen += 1
        existing = nb.find_existing(mac=mac)
        if existing:
            book.existing += 1
            continue
        ip = lnms.ip_for_mac(mac)
        info = link_info.get(mac)
        edge, _reason = lnms.edge_port(mac, vlan=speaker_vlan)
        switch = info[2] if info else (edge[0] if edge else "")
        ifname = info[3] if info else (edge[1] if edge else "")
        site = sites.resolve(switch, ip, mac=mac)
        if not site:
            book.skipped.append((fmt_mac(mac), "site could not be proven"))
            continue
        model = model_from(f"{info[0] if info else ''} {info[1] if info else ''}")
        lname = (info[0] if info else "").split(".")[0]
        if lname and "AXIS" not in lname.upper():
            name = lname                      # site-given LLDP name
        elif lname:
            name = f"{site.upper()}-SPK-{mac[-4:].upper()}"
        else:
            name = f"{site.upper()}-SPK-{mac[-4:].upper()}"
        evidence = [f"Axis audio OUI on VLAN {speaker_vlan} via LibreNMS"]
        if switch:
            evidence.append(f"switch {switch} port {ifname}")
        if ip:
            evidence.append(f"IP {ip}")
        cand = {
            "name": name, "type_model": model, "role_slug": "intercom-paging",
            "site_slug": site, "serial": "", "mac": mac, "ip": ip,
            "comments": f"Added by discover_speakers.py {today}: " + "; ".join(evidence) + ".",
        }
        if edge and (switch, ifname) == edge[:2] and nb.find_existing(name=switch) == switch:
            cand["cable"] = (switch, ifname)
        try:
            book.plan_or_create(nb, cand)
        except Exception as e:
            book.errors.append(f"{name}: {e}")
        if args.limit and len(book.new) >= args.limit:
            break

    book.summary("discover_speakers")
    return 0 if not book.errors else 1


if __name__ == "__main__":
    sys.exit(main())
