#!/usr/bin/env python3
"""
discover_phones.py - find Cisco IP phones / ATAs that are on the wire but not
yet in NetBox, and (with --apply) add them.

How it works (no CUCM admin access needed):
  * Phones ride VLAN 18. Candidates come from two evidence sources:
      1. CDP neighbor records in LibreNMS - a phone self-identifies as
         SEP<MAC> / ATA<MAC> and CDP gives the exact model and the exact
         switch + port.
      2. VLAN 18 FDB MACs not yet in NetBox, verified one by one against
         the CUCM TFTP servers (TFTP_SERVERS, port 6970): if a config
         file SEP<MAC>.cnf.xml (or ATA<MAC>.cnf.xml) exists, it is a phone.
         The config also yields the directory number and the firmware
         family.
  * Voice gateways share Cisco OUIs with phones - any MAC whose ARP
    address is a gateway-pattern address (10.x.18.21 / .253 / .254) is
    excluded unless CDP itself calls it a phone (learned the hard way:
    gateway MACs were misclassified once).
  * NetBox name is the CUCM device name: SEP<MAC> or ATA<MAC>.

Default is --dry-run. --apply needs NETBOX_API_TOKEN. See README.md.
"""

import argparse
import re
import sys
from datetime import date

import requests

from netbox_common import (NetBox, RunBook, add_common_args, fail_and_exit,
                           fmt_mac, norm_mac, setup_logging)
from librenms_common import LibreNMS, SiteResolver
from discovery_policy import vlan, require_fresh_snapshot

import os

GATEWAY_SUFFIXES = (".18.21", ".18.253", ".18.254")
AXIS_AUDIO_OUIS = ("b8a44f", "e82725")


def tftp_servers():
    raw = os.environ.get("TFTP_SERVERS", "192.0.2.15,192.0.2.14")
    return [s.strip() for s in raw.split(",") if s.strip()]


def fetch_config(kind, mac):
    """Fetch the phone config XML from the CUCM TFTP HTTP service.
    Returns the XML text or ''."""
    name = f"{kind}{mac.upper()}"
    for srv in tftp_servers():
        try:
            r = requests.get(f"http://{srv}:6970/{name}.cnf.xml", timeout=5)
            if r.status_code == 200 and "<device" in r.text:
                return r.text
        except requests.RequestException:
            continue
    return ""


def parse_config(xml):
    """Pull (directory numbers, firmware family) out of a phone config."""
    dns = re.findall(r"<dirNumber>(\d+)</dirNumber>", xml or "")
    if not dns:
        dns = re.findall(r"<featureLabel>([\d\-]+)</featureLabel>", xml or "")
    fam = ""
    m = re.search(r"(sip\d{4})[.\-]", xml or "")
    if m:
        fam = m.group(1)
    return dns, fam


def model_from(platform, fam, kind):
    p = platform or ""
    for model in ("8811", "8851", "8841", "8832", "7841"):
        if model in p:
            return f"IP Phone {model}"
    if kind == "ATA" or "ATA" in p:
        return "ATA191-K9"
    if fam == "sip88xx":
        return "IP Phone 88xx"
    if fam == "sip78xx":
        return "IP Phone 78xx"
    if "88" in p:
        return "IP Phone 88xx"
    if "78" in p:
        return "IP Phone 78xx"
    return "IP Phone"


def main():
    ap = argparse.ArgumentParser(description="Discover Cisco IP phones/ATAs and add new ones to NetBox.")
    add_common_args(ap)
    args = ap.parse_args()
    log = setup_logging("discover_phones")
    try:
        nb = NetBox(apply=args.apply, logger=log)
        lnms = LibreNMS(logger=log)
        voice_vlan = vlan("VOICE_VLAN", 18)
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

    # candidate table: mac -> evidence dict
    cands = {}

    def note(mac, **kw):
        if not mac:
            return
        c = cands.setdefault(mac, {"mac": mac, "kind": "SEP", "platform": "",
                                   "switch": "", "ifname": "", "via": []})
        for k, v in kw.items():
            if v and k != "via":
                c[k] = v
        c["via"].append(kw.get("via", ""))

    # source 1: CDP self-identified phones (exact model + exact port)
    for ph in lnms.cdp_phones():
        if ph["mac"]:
            note(ph["mac"], kind=ph["kind"], platform=ph["platform"],
                 switch=ph["switch"], ifname=ph["ifname"], via="CDP")

    # source 2: VLAN 18 FDB MACs unknown to NetBox - TFTP verifies them
    fdb18 = {norm_mac(r["mac"]) for r in lnms.fdb if str(r.get("vlan")) == str(voice_vlan)}
    for mac in sorted(fdb18):
        if not mac or mac in cands or mac[:6] in AXIS_AUDIO_OUIS:
            continue
        if nb.find_existing(mac=mac):
            continue
        ip = lnms.ip_for_mac(mac)
        if ip.endswith(GATEWAY_SUFFIXES):
            continue
        xml = fetch_config("SEP", mac)
        kind = "SEP"
        if not xml:
            xml = fetch_config("ATA", mac)
            kind = "ATA"
        if xml:
            note(mac, kind=kind, via="TFTP")
            cands[mac]["xml"] = xml

    for mac in sorted(cands):
        c = cands[mac]
        book.seen += 1
        existing = nb.find_existing(mac=mac)
        if existing:
            book.existing += 1
            continue
        ip = lnms.ip_for_mac(mac)
        if ip.endswith(GATEWAY_SUFFIXES) and "CDP" not in c["via"]:
            book.skipped.append((fmt_mac(mac), "gateway-pattern address, not CDP-proven as a phone"))
            continue
        xml = c.get("xml") or (fetch_config(c["kind"], mac) if "CDP" in c["via"] else "")
        dns, fam = parse_config(xml)
        model = model_from(c["platform"], fam, c["kind"])
        switch, ifname = c["switch"], c["ifname"]
        edge, _r = lnms.edge_port(mac, vlan=voice_vlan)
        if not switch:
            if edge:
                switch, ifname = edge[0], edge[1]
        site = sites.resolve(switch, ip, mac=mac)
        if not site:
            book.skipped.append((fmt_mac(mac), "site could not be proven"))
            continue
        name = f"{c['kind']}{mac.upper()}"
        evidence = ["via " + "+".join(sorted(set(v for v in c["via"] if v)))]
        if dns:
            evidence.append("DN " + ", ".join(dns[:3]))
        if switch:
            evidence.append(f"switch {switch} port {ifname}")
        if ip:
            evidence.append(f"IP {ip}")
        cand = {
            "name": name, "type_model": model, "role_slug": "voice",
            "site_slug": site, "serial": "", "mac": mac, "ip": ip,
            "comments": f"Added by discover_phones.py {today}: Cisco IP phone; " + "; ".join(evidence) + ".",
        }
        if edge and (switch, ifname) == edge[:2] and nb.find_existing(name=switch) == switch:
            cand["cable"] = (switch, ifname)
        try:
            book.plan_or_create(nb, cand)
        except Exception as e:
            book.errors.append(f"{name}: {e}")
        if args.limit and len(book.new) >= args.limit:
            break

    book.summary("discover_phones")
    return 0 if not book.errors else 1


if __name__ == "__main__":
    sys.exit(main())
