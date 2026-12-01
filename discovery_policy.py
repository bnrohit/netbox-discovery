"""Shared deployment policy. Values are read after .env is loaded; no secrets."""
import ipaddress
import json
import os
import time
from pathlib import Path


def networks(key, default=""):
    return tuple(ipaddress.ip_network(v.strip(), strict=True)
                 for v in os.environ.get(key, default).split(",") if v.strip())


def vlan(key, default):
    value = int(os.environ.get(key, str(default)))
    if not 1 <= value <= 4094:
        raise ValueError(f"{key} must be between 1 and 4094")
    return value


def ip_in(ip, prefixes):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in prefix for prefix in prefixes)


def endpoint_ip(ip, kind):
    """Explicit CIDRs take precedence; legacy third-octet heuristic is fallback."""
    if kind not in ("camera", "speaker"):
        raise ValueError("Unknown endpoint kind")
    prefixes = networks(kind.upper() + "_CIDRS")
    if prefixes:
        return ip_in(ip, prefixes)
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    octets = a.packed
    return octets[0] == 10 and octets[2] == (16 if kind == "camera" else 18)


def camera_exclusion(ip):
    if not ip:
        return ""
    if ip_in(ip, networks("NON_CAMERA_PREFIXES", "10.0.16.0/24,10.0.17.0/24,10.100.16.0/24,10.100.17.0/24,10.250.16.0/24,10.250.17.0/24")):
        return "excluded non-camera CIDR"
    if not endpoint_ip(ip, "camera"):
        return "ARP address outside camera networks"
    if ip_in(ip, networks("ENDPOINT_GATEWAY_CIDRS")) or (
            not os.environ.get("CAMERA_CIDRS") and ip.endswith(".1")):
        return "gateway address"
    return ""


def site_networks(slugs):
    """Longest-prefix site mapping. Reject unknown sites and ambiguous identical CIDRs."""
    mapping = json.loads(os.environ.get("SITE_CIDR_MAP", "{}"))
    if not isinstance(mapping, dict):
        raise ValueError("SITE_CIDR_MAP must be a JSON object")
    result = {}
    for cidr, site in mapping.items():
        network = ipaddress.ip_network(cidr, strict=True)
        if site not in slugs:
            raise ValueError(f"SITE_CIDR_MAP contains unknown site {site!r}")
        if network in result and result[network] != site:
            raise ValueError("Conflicting site CIDR mapping")
        result[network] = site
    return sorted(result.items(), key=lambda item: -item[0].prefixlen)


def mapped_site(ip, mapping):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    return next((site for net, site in mapping if address in net), "")


def snapshot_report(directory, filenames, now=None):
    """File modification time is export-age proxy, not device poll time."""
    max_hours = float(os.environ.get("SNAPSHOT_MAX_AGE_HOURS", "24"))
    if not 0 < max_hours <= 8760:
        raise ValueError("SNAPSHOT_MAX_AGE_HOURS must be positive and at most 8760")
    now = time.time() if now is None else now
    result = {}
    for name in filenames:
        try:
            age = (now - (Path(directory) / name).stat().st_mtime) / 3600
            status = "future timestamp" if age < -0.1 else "stale" if age > max_hours else "fresh"
            result[name] = {"status": status, "age_hours": round(max(0, age), 2)}
        except FileNotFoundError:
            result[name] = {"status": "missing", "age_hours": None}
    return result


def require_fresh_snapshot(source, filenames):
    if source.mode != "snapshot":
        return
    issues = [f"{name}: {info['status']}" for name, info in
              snapshot_report(source.snapdir, filenames).items() if info["status"] != "fresh"]
    if issues:
        raise ValueError("Apply blocked: refresh LibreNMS exports (" + ", ".join(issues) + ")")
