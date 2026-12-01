#!/usr/bin/env python3
"""ExtremeCloud IQ AP inventory. Read-only by default; explicit merge-only apply."""
import argparse
import ipaddress
import os
import sys
import time
from collections import Counter

import requests
from netbox_common import NetBox, RunBook, add_common_args, setup_logging, norm_mac
from librenms_common import SiteResolver


API = "https://api.extremecloudiq.com/devices"


def list_devices(token, session=None, sleep=time.sleep):
    if not token:
        raise ValueError("XIQ_API_TOKEN not configured")
    session = session or requests.Session()
    result = []
    seen = set()
    for page in range(1, 1001):
        for attempt in range(4):
            response = session.get(API, params={"page": page, "limit": 100, "views": "detail"},
                                   headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                                   timeout=(10, 60), allow_redirects=False)
            if response.status_code not in (429, 502, 503, 504):
                break
            if attempt == 3:
                raise ValueError(f"XIQ HTTP {response.status_code}: retry budget exhausted")
            try:
                delay = max(1, int(response.headers.get("Retry-After", 2 ** attempt)))
            except ValueError:
                delay = 2 ** attempt
            if delay > 60:
                raise ValueError("XIQ requested a retry delay over 60 seconds; retry later")
            sleep(delay)
        if response.status_code != 200:
            raise ValueError(f"XIQ HTTP {response.status_code}; check token, permission or service")
        payload = response.json()
        rows = payload.get("data")
        total_pages = payload.get("total_pages")
        if (not isinstance(rows, list) or not isinstance(total_pages, int)
                or payload.get("page") != page or total_pages < 0 or total_pages > 1000
                or (page < total_pages and not rows)):
            raise ValueError("Invalid XIQ pagination response")
        for row in rows:
            device_id = row.get("id")
            if device_id is None or device_id in seen:
                raise ValueError("Missing or repeated XIQ device ID; incomplete inventory")
            seen.add(device_id)
            result.append(row)
        if page >= total_pages:
            if payload.get("total_count") != len(result):
                raise ValueError("XIQ count changed during enumeration; retry before applying")
            return result
    raise ValueError("XIQ page limit exceeded")


def candidates(rows, resolver):
    """Yield (candidate, reason). Do not infer a cable or a prefix length."""
    aps = [r for r in rows if r.get("device_function") == "AP" and not r.get("simulated")]
    serials = Counter(str(r.get("serial_number") or "").strip().upper() for r in aps)
    macs = Counter(norm_mac(r.get("mac_address")) for r in aps)
    names = Counter(str(r.get("hostname") or "").strip().casefold() for r in aps)
    for row in aps:
        serial = str(row.get("serial_number") or "").strip()
        mac = norm_mac(row.get("mac_address"))
        name = str(row.get("hostname") or "").strip()
        model = str(row.get("product_type") or "").strip().replace("_", "-")
        base = {"name": name or serial or "unnamed AP"}
        if not (serial and mac and name and model) or serials[serial.upper()] != 1 or macs[mac] != 1 or names[name.casefold()] != 1:
            yield base, "missing or duplicate AP identity"
            continue
        ip = str(row.get("ip_address") or "") if row.get("connected") is True else ""
        site = resolver.resolve(name, ip)
        if not site:
            yield base, "site not proven or conflicting"
            continue
        # Cloud membership is not edge-port evidence; do not invent a cable.
        # Record only a valid IPv4 address with an explicit mask.
        address, prefix = "", None
        try:
            mask = row.get("subnet_mask")
            if ip and mask:
                iface = ipaddress.IPv4Interface(f"{ip}/{mask}")
                address, prefix = str(iface.ip), iface.network.prefixlen
        except ValueError:
            pass
        cand = {"name": name, "serial": serial, "mac": mac, "type_model": model,
                "role_slug": "access-point", "site_slug": site, "ip": address,
                "comments": "ExtremeCloud IQ inventory; connected=" + str(row.get("connected") is True)}
        if prefix is not None:
            cand["ip_prefix_len"] = prefix
        yield cand, ""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_common_args(parser)
    args = parser.parse_args()
    log = setup_logging("discover_xiq")
    try:
        rows = list_devices(os.environ.get("XIQ_API_TOKEN", "").strip())
        nb = NetBox(apply=args.apply, logger=log)
        if args.apply and nb.mode != "api":
            raise ValueError("Apply requires a NetBox write token")
        resolver = SiteResolver(nb)
        book = RunBook(log, args.apply, nb.mode)
        for cand, reason in candidates(rows, resolver):
            book.seen += 1
            if reason:
                book.skipped.append((cand["name"], reason))
                continue
            if nb.find_existing(serial=cand["serial"], mac=cand["mac"], name=cand["name"]):
                book.existing += 1
                continue
            try:
                book.plan_or_create(nb, cand)
            except Exception as exc:
                book.errors.append(f"{cand['name']}: {exc}")
            if args.limit and len(book.new) >= args.limit:
                break
        book.summary("discover_xiq")
        return int(bool(book.errors))
    except Exception as exc:
        log.error("XIQ collection failed: %s", exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
