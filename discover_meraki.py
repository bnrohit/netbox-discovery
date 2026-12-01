#!/usr/bin/env python3
"""
discover_meraki.py - find Meraki devices (switches, APs) in the Meraki
Dashboard that are not yet in NetBox, and (with --apply) add them.

How it works:
  * Pulls every device in the Meraki organization (org id in MERAKI_ORG_ID)
    and every network.
    A Meraki network maps to the NetBox site with the same site code.
  * Dedupe is by serial number - Meraki serials are what NetBox already
    carries for this fleet.
  * For each NEW device the script also reads the device's LLDP/CDP
    neighbors from the Dashboard and records the uplink: the neighbor
    switch + port become the device's cable in NetBox.
  * Models the estate does not track in NetBox (MV cameras, MG, MT, MX
    without a NetBox device type, ...) are counted and skipped, never
    guessed.

Needs MERAKI_API_KEY. Default is --dry-run. --apply also needs
NETBOX_API_TOKEN. See README.md.
"""

import argparse
import os
import sys
import time
from datetime import date

import requests

from netbox_common import (NetBox, RunBook, add_common_args, fail_and_exit,
                           setup_logging)

API_BASE = "https://api.meraki.com/api/v1"
ROLE_BY_PREFIX = (("MS", "switch", "Meraki "), ("MR", "access-point", ""))


class MerakiError(Exception):
    pass


class Meraki:
    def __init__(self, key, logger):
        self.log = logger
        self.s = requests.Session()
        self.s.headers.update({"X-Cisco-Meraki-API-Key": key,
                               "Accept": "application/json"})

    def get(self, path):
        time.sleep(0.25)  # stay well under the org rate limit
        r = self.s.get(f"{API_BASE}{path}", timeout=60)
        if r.status_code == 401:
            raise MerakiError("Meraki API returned 401 - MERAKI_API_KEY is wrong or revoked.")
        if r.status_code == 403:
            raise MerakiError("Meraki API returned 403 - the key's account lacks org access.")
        if r.status_code == 429:
            raise MerakiError("Meraki API rate limit (429). Wait a few minutes and re-run.")
        r.raise_for_status()
        return r.json()

    def org_devices(self, org):
        return self.get(f"/organizations/{org}/devices")

    def org_networks(self, org):
        return self.get(f"/organizations/{org}/networks")

    def lldp_cdp(self, serial):
        try:
            return self.get(f"/devices/{serial}/lldpCdp")
        except Exception:
            return {}


def site_for_network(net_name, slugs_by_lower):
    """Meraki networks are named by site code (sometimes 'CODE - Name').
    Returns the site's slug exactly as NetBox stores it (slugs in the
    original deployment are uppercase site codes, e.g. 'SITE-A') - the
    API lookup is case-sensitive."""
    for token in (net_name or "").replace("-", " ").split():
        slug = slugs_by_lower.get(token.lower())
        if slug:
            return slug
    return ""


def main():
    ap = argparse.ArgumentParser(description="Discover Meraki devices and add new ones to NetBox.")
    add_common_args(ap)
    args = ap.parse_args()
    log = setup_logging("discover_meraki")
    key = os.environ.get("MERAKI_API_KEY", "").strip()
    if not key:
        fail_and_exit(log, "MERAKI_API_KEY is not set. The Meraki script cannot run without it "
                           "(see README 'Prerequisites').", code=2)
    org = os.environ.get("MERAKI_ORG_ID", "123456").strip()
    try:
        nb = NetBox(apply=args.apply, logger=log)
    except Exception as e:
        fail_and_exit(log, str(e))
    if args.apply and nb.mode != "api":
        fail_and_exit(log, "--apply needs NETBOX_API_TOKEN (snapshot mode is read-only). See README.")
    mk = Meraki(key, log)
    book = RunBook(log, args.apply, nb.mode)
    today = date.today().isoformat()
    slugs_by_lower = {s.lower(): s for s in nb.site_slugs()}
    known_type_models = {d.get("type", "") for d in nb.devices}

    try:
        networks = {n["id"]: n.get("name", "") for n in mk.org_networks(org)}
        devices = mk.org_devices(org)
    except Exception as e:
        fail_and_exit(log, f"Meraki API failed: {e}", code=3)
    log.info("Meraki org %s: %d networks, %d devices", org, len(networks), len(devices))

    for dev in devices:
        model = dev.get("model", "")
        role = type_model = None
        for prefix, r, type_prefix in ROLE_BY_PREFIX:
            if model.startswith(prefix):
                role, type_model = r, f"{type_prefix}{model}"
                break
        if not role:
            continue  # MV/MG/MT/MX etc. - counted in the raw total only
        book.seen += 1
        serial = (dev.get("serial") or "").strip()
        name = (dev.get("name") or "").strip() or serial
        if nb.find_existing(serial=serial, name=name):
            book.existing += 1
            continue
        site = site_for_network(networks.get(dev.get("networkId"), ""), slugs_by_lower)
        if not site:
            book.skipped.append((name, f"network '{networks.get(dev.get('networkId'))}' maps to no NetBox site"))
            continue
        if nb.mode == "snapshot" and known_type_models and type_model not in known_type_models:
            book.skipped.append((name, f"device type '{type_model}' not seen in the NetBox snapshot - verify the type exists before --apply"))
            continue
        cand = {
            "name": name, "type_model": type_model, "role_slug": role,
            "site_slug": site, "serial": serial,
            "mac": dev.get("mac", ""), "ip": dev.get("lanIp", "") or "",
            "comments": f"Added by discover_meraki.py {today}: Meraki Dashboard org {org}, "
                        f"network {networks.get(dev.get('networkId'), '')}.",
        }
        # uplink from LLDP/CDP: the neighbor that is a switch already in NetBox.
        # For APs the cable is created (their NetBox interface is eth0). For
        # switches the uplink is recorded in the comments instead - a new
        # switch's real port model is created by hand, not guessed here.
        neigh = mk.lldp_cdp(serial)
        for port_key, pdata in (neigh.get("ports") or {}).items():
            for proto in ("cdp", "lldp"):
                n = (pdata or {}).get(proto) or {}
                sysname = (n.get("systemName") or n.get("deviceId") or "").split(".")[0]
                if sysname and nb.find_existing(name=sysname):
                    peer_port = n.get("portId") or n.get("portName") or ""
                    if role == "access-point":
                        cand["cable"] = (sysname, peer_port)
                    else:
                        cand["comments"] += f" Uplink (Meraki LLDP): {sysname} port {peer_port}."
                    break
            if cand.get("cable") or "Uplink (Meraki LLDP)" in cand["comments"]:
                break
        try:
            book.plan_or_create(nb, cand)
        except Exception as e:
            book.errors.append(f"{name}: {e}")
        if args.limit and len(book.new) >= args.limit:
            break

    book.summary("discover_meraki")
    return 0 if not book.errors else 1


if __name__ == "__main__":
    sys.exit(main())
