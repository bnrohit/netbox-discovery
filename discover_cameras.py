#!/usr/bin/env python3
"""
discover_cameras.py - find cameras that are on the wire but not yet in NetBox,
and (with --apply) add them.

How it works:
  * Cameras ride VLAN 16. Anything learned on VLAN 16 in LibreNMS
    (FDB + ARP) is treated as a camera unless it is proven to be something
    else (Verkada intercoms and SV23 sensors ride the same VLAN and are
    excluded by their LLDP names; site gateways and infrastructure MACs
    are excluded too).
  * The feeding switch + port come from the strict FDB edge-port rule
    (see librenms_common.edge_port) or from the LLDP neighbor record.
  * Most cameras are Verkada (cloud-managed, no SNMP, serial not on
    the wire) - records are deduped by MAC and named from the LLDP system
    name when known, else <SITE>-CAM-<last IP octet / MAC tail>.
  * The headquarters/core ranges in NON_CAMERA_PREFIXES below are NOT
    camera VLANs (SAN/iDRAC/infrastructure live there) and are excluded.
    Set NON_CAMERA_PREFIXES to your own core ranges.

Default is --dry-run (prints what WOULD be added, writes nothing).
--apply writes to NetBox and needs NETBOX_API_TOKEN. See README.md.
"""

import argparse
import sys
from datetime import date

from netbox_common import (NetBox, RunBook, add_common_args, fail_and_exit,
                           fmt_mac, norm_mac, setup_logging)
from librenms_common import LibreNMS, SiteResolver

NON_CAMERA_PREFIXES = ("10.0.16.", "10.0.17.")  # EXAMPLE core/HQ ranges - set yours
VRRP_MAC = "00005e000110"
AIPHONE_OUI = "000baa"   # Aiphone door intercoms ride VLAN 16 - not cameras


def is_camera_link_name(name, platform):
    n = (name or "").strip()
    if not n:
        return False
    if "intercom" in n.lower() or n.upper() == "SV23" or "SV23" in (platform or ""):
        return False
    return True


def main():
    ap = argparse.ArgumentParser(description="Discover VLAN 16 cameras and add new ones to NetBox.")
    add_common_args(ap)
    args = ap.parse_args()
    log = setup_logging("discover_cameras")
    try:
        nb = NetBox(apply=args.apply, logger=log)
        lnms = LibreNMS(logger=log)
    except Exception as e:
        fail_and_exit(log, str(e))
    if args.apply and nb.mode != "api":
        fail_and_exit(log, "--apply needs NETBOX_API_TOKEN (snapshot mode is read-only). See README.")
    log.info("NetBox mode: %s | LibreNMS mode: %s", nb.mode, lnms.mode)
    sites = SiteResolver(nb, lnms)
    book = RunBook(log, args.apply, nb.mode)
    today = date.today().isoformat()

    # population: distinct MACs on VLAN 16 (FDB) + ARP-only MACs whose
    # address is on a camera subnet (third octet 16 - parse, never substring)
    macs = {}
    for r in lnms.fdb:
        if int(r["vlan"]) == 16:
            macs.setdefault(norm_mac(r["mac"]), {})
    for r in lnms.arp_rows:
        parts = (r.get("ip") or "").split(".")
        if len(parts) == 4 and parts[0] == "10" and parts[2] == "16":
            macs.setdefault(norm_mac(r.get("mac")), {})

    for mac in sorted(macs):
        if not mac or mac == VRRP_MAC:
            continue
        book.seen += 1
        ip = lnms.ip_for_mac(mac)
        octets = ip.split(".") if ip else []
        if len(octets) == 4 and tuple(octets[:3]) in (("10", "250", "16"), ("10", "250", "17"),
                                                      ("10", "100", "16"), ("10", "100", "17")):
            book.skipped.append((fmt_mac(mac), "NOC/CORE range - not a camera VLAN"))
            continue
        if mac[:6] == AIPHONE_OUI:
            book.skipped.append((fmt_mac(mac), "Aiphone intercom - not a camera"))
            continue
        if len(octets) == 4 and octets[2] in ("16", "18") and octets[3] == "1":
            book.skipped.append((fmt_mac(mac), "site gateway SVI address"))
            continue
        if len(octets) == 4 and octets[2] != "16":
            book.skipped.append((fmt_mac(mac), f"ARP address {ip} is not on a camera VLAN"))
            continue
        existing = nb.find_existing(mac=mac)
        if existing:
            book.existing += 1
            continue
        edge, reason = lnms.edge_port(mac, vlan=16)
        link = lnms.link_on_port(edge[2], edge[3]) if edge else None
        lname = (link or {}).get("remote_hostname", "")
        lplat = (link or {}).get("remote_platform", "")
        if lname and not is_camera_link_name(lname, lplat):
            book.skipped.append((fmt_mac(mac), f"LLDP says not a camera ({lname})"))
            continue
        site = sites.resolve(edge[0] if edge else "", ip, mac=mac)
        if not site:
            book.skipped.append((fmt_mac(mac), "site could not be proven"))
            continue
        if not edge and not ip:
            book.skipped.append((fmt_mac(mac), "no edge port and no IP - evidence too thin"))
            continue
        if lname and not lname.upper().startswith(("SEP", "ATA")):
            name = lname.split(".")[0]
        elif ip:
            name = f"{site.upper()}-CAM-{ip.split('.')[-1]}"
        else:
            name = f"{site.upper()}-CAM-{mac[-4:].upper()}"
        evidence = []
        evidence.append("VLAN 16 FDB/ARP via LibreNMS")
        if edge:
            evidence.append(f"switch {edge[0]} port {edge[1]}")
        if ip:
            evidence.append(f"IP {ip}")
        cand = {
            "name": name, "type_model": "Camera", "role_slug": "security",
            "site_slug": site, "serial": "", "mac": mac, "ip": ip,
            "comments": f"Added by discover_cameras.py {today}: " + "; ".join(evidence) + ".",
        }
        if edge and nb.find_existing(name=edge[0]):
            cand["cable"] = (edge[0], edge[1])
        try:
            book.plan_or_create(nb, cand)
        except Exception as e:
            book.errors.append(f"{name}: {e}")
        if args.limit and len(book.new) >= args.limit:
            break

    book.summary("discover_cameras")
    return 0 if not book.errors else 1


if __name__ == "__main__":
    sys.exit(main())
