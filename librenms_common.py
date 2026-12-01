#!/usr/bin/env python3
"""
librenms_common.py - LibreNMS evidence access for the discovery scripts.

LibreNMS is the aggregation point for switch FDB (MAC) tables, ARP
tables and CDP/LLDP neighbor links - the evidence the NetBox population
passes are built from. Two access modes:

  * Snapshot mode (default): reads JSON files from LIBRENMS_SNAPSHOT_DIR
    (default <script folder>/data): lnms_devices.json, lnms_ports.json,
    lnms_fdb.json, lnms_links.json, lnms_arp.json. See README for how the
    snapshots are refreshed.
  * API mode: if LIBRENMS_API_TOKEN is set and no snapshot files exist, the
    LibreNMS API is used for devices / ports_fdb / arp. (The links endpoint
    is per-device in the API, so link-based names are snapshot-only; the
    scripts degrade gracefully - generated names, TFTP model lookup.)

Environment variables:
  LIBRENMS_URL           default https://librenms.example.com
  LIBRENMS_API_TOKEN     LibreNMS API token (optional)
  LIBRENMS_SNAPSHOT_DIR  default <script folder>/data
"""

import json
import logging
import os
from pathlib import Path

import requests

from netbox_common import norm_mac, load_dotenv
from discovery_policy import site_networks, mapped_site

HERE = Path(__file__).resolve().parent
DEFAULT_LNMS_URL = "https://librenms.example.com"

# Platforms that mean "the neighbor is network infrastructure" (a switch or
# router), used to tell link/uplink ports apart from edge ports.
INFRA_HINTS = ("WS-C", "Catalyst", "C9300", "C9500", "C9200", "Nexus", "MS1", "MS2",
               "Meraki", "Extreme", "X440", "X450", "X460", "X465", "X590", "X690",
               "Summit", "6509", "3750", "2960", "ISR", "C8200", "C8300", "Tellabs",
               "Zhone", "OLT", "ONT")


class LibreNMSError(Exception):
    pass


class LibreNMS:
    def __init__(self, logger=None):
        load_dotenv()
        self.log = logger or logging.getLogger("librenms")
        self.session = requests.Session()
        self.tls_verify = os.environ.get("LIBRENMS_CA_BUNDLE") or True
        self.url = os.environ.get("LIBRENMS_URL", DEFAULT_LNMS_URL).rstrip("/")
        self.token = os.environ.get("LIBRENMS_API_TOKEN", "").strip()
        self.snapdir = Path(os.environ.get("LIBRENMS_SNAPSHOT_DIR", HERE / "data"))
        self.devices = {}        # device_id -> row
        self.ports = {}          # port_id -> row
        self.ports_by_device = {}  # device_id -> [port rows]
        self.fdb = []            # rows: mac, device_id, port_id, vlan
        self.arp = {}            # norm mac -> ip (first seen)
        self.arp_rows = []
        self.links = []          # rows: local_device_id, local_port_id, remote_*
        self.mode = "snapshot"
        self._load()
        self._build_indexes()

    # ---------------- loading ----------------

    def _snap(self, name):
        p = self.snapdir / name
        if p.exists():
            return json.loads(p.read_text())
        return None

    def _load(self):
        dev = self._snap("lnms_devices.json")
        if dev is not None:
            self.mode = "snapshot"
            for r in dev:
                self.devices[int(r["device_id"])] = r
            for r in self._snap("lnms_ports.json") or []:
                self.ports[int(r["port_id"])] = r
                self.ports_by_device.setdefault(int(r["device_id"]), []).append(r)
            self.fdb = self._snap("lnms_fdb.json") or []
            self.arp_rows = self._snap("lnms_arp.json") or []
            self.links = self._snap("lnms_links.json") or []
            return
        if self.token:
            self.mode = "api"
            self._load_api()
            return
        raise LibreNMSError(
            f"No LibreNMS snapshot in {self.snapdir} and LIBRENMS_API_TOKEN is not set. "
            "Refresh the snapshots or set a token (see README).")

    def _api_get(self, path):
        r = self.session.get(f"{self.url}/api/v0{path}",
                         headers={"X-Auth-Token": self.token},
                         verify=self.tls_verify, timeout=(10, 120), allow_redirects=False)
        if 300 <= r.status_code < 400:
            raise LibreNMSError("Unexpected API redirect; check LIBRENMS_URL")
        if r.status_code == 401:
            raise LibreNMSError("LibreNMS API returned 401 - LIBRENMS_API_TOKEN is wrong or missing.")
        r.raise_for_status()
        return r.json()

    def _load_api(self):
        for r in self._api_get("/devices").get("devices", []):
            self.devices[int(r["device_id"])] = {
                "device_id": r["device_id"], "hostname": r.get("hostname", ""),
                "sysname": r.get("sysName", ""), "hardware": r.get("hardware", "") or "",
                "serial": r.get("serial", "") or "", "os": r.get("os", "") or "",
                "type": r.get("type", "") or ""}
        try:
            for r in self._api_get("/ports_fdb").get("ports_fdb", []):
                self.fdb.append({"mac": r.get("mac_address", ""), "device_id": r.get("device_id", 0),
                                 "port_id": r.get("port_id", 0), "vlan": r.get("vlan", 0)})
        except Exception as e:  # endpoint absent on older LibreNMS
            raise LibreNMSError(f"LibreNMS API has no usable /ports_fdb endpoint ({e}). "
                                "Use snapshot mode instead (see README).")
        for d_id in list(self.devices):
            try:
                for r in self._api_get(f"/devices/{d_id}/ports").get("ports", []):
                    self.ports[int(r["port_id"])] = {
                        "port_id": r["port_id"], "device_id": d_id,
                        "ifname": r.get("ifName", ""), "ifdescr": r.get("ifDescr", "") or ""}
            except Exception:
                pass
        # ARP via the address-resolution resource if present; absence is non-fatal.
        try:
            for r in self._api_get("/address-resolution").get("arp", []):
                self.arp_rows.append({"ip": r.get("ipv4_address", ""), "mac": r.get("mac_address", ""),
                                      "device_id": r.get("device_id", 0), "port_id": r.get("port_id", 0)})
        except Exception:
            self.log.warning("LibreNMS API: no ARP resource; IP assignment will be partial.")

    def _build_indexes(self):
        self._arp_reporters = {}
        ip_sets = {}
        for r in self.arp_rows:
            m = norm_mac(r.get("mac"))
            if m:
                if r.get("ip"):
                    ip_sets.setdefault(m, set()).add(r["ip"])
                reporter = self.device_name(r.get("device_id", 0))
                if reporter:
                    self._arp_reporters.setdefault(m, set()).add(reporter)
        self.arp = {m: next(iter(ips)) for m, ips in ip_sets.items() if len(ips) == 1}
        self._fdb_by_mac = {}
        # port load = distinct MACs learned on the port (across snapshot FDB)
        self._port_load = {}
        seen = {}
        for r in self.fdb:
            key = int(r["port_id"])
            mac = norm_mac(r.get("mac"))
            if mac:
                seen.setdefault(key, set()).add(mac)
                self._fdb_by_mac.setdefault(mac, []).append(r)
        self._port_load = {k: len(v) for k, v in seen.items()}
        # infrastructure (link) ports: local port whose link neighbor is a switch/router
        self._infra_ports = set()
        self._link_by_port = {}
        for lk in self.links:
            key = (int(lk["local_device_id"]), int(lk["local_port_id"]))
            self._link_by_port[key] = lk
            plat = (lk.get("remote_platform") or "")
            rhost = (lk.get("remote_hostname") or "")
            if any(h.lower() in plat.lower() for h in INFRA_HINTS) or self._hostname_is_switch(rhost):
                self._infra_ports.add(key)

    def _hostname_is_switch(self, hostname):
        """True if the neighbor hostname belongs to a LibreNMS network device."""
        h = (hostname or "").split(".")[0].lower()
        for d in self.devices.values():
            for cand in (d.get("hostname", ""), d.get("sysname", "")):
                if cand and cand.split(".")[0].lower() == h:
                    return (d.get("type", "").lower() in ("network", "wireless")
                            or d.get("os", "").lower() in ("ios", "iosxe", "nxos", "extremexos",
                                                           "meraki", "edgeswitch", "procurve"))
        return False

    # ---------------- evidence lookups ----------------

    def device_name(self, device_id):
        d = self.devices.get(int(device_id))
        if not d:
            return ""
        return (d.get("sysname") or d.get("hostname") or "").split(".")[0]

    def port_name(self, port_id):
        p = self.ports.get(int(port_id))
        return p.get("ifname", "") if p else ""

    def ip_for_mac(self, mac):
        return self.arp.get(norm_mac(mac), "")

    def arp_reporter_name(self, mac):
        """Name of the LibreNMS device (usually the site's L3 switch) that
        reported this MAC's ARP entry - its hostname carries the site code."""
        m = norm_mac(mac)
        reporters = self._arp_reporters.get(m, set())
        return next(iter(reporters)) if len(reporters) == 1 else ""

    def fdb_sightings(self, mac, vlan=None):
        m = norm_mac(mac)
        return [r for r in self._fdb_by_mac.get(m, ())
                if vlan is None or str(r.get("vlan")) == str(vlan)]

    def link_on_port(self, device_id, port_id):
        return self._link_by_port.get((int(device_id), int(port_id)))

    def edge_port(self, mac, vlan=None):
        # (port-channels are never edge ports - a device seen only behind a
        # Po is behind another switch, so its port is not proven)
        """
        The strict edge-port rule from the original population passes:
        among the MAC's FDB sightings, ignore infrastructure/link ports;
        the winner must be the unique least-loaded port and carry <= 8 MACs.
        Returns (switch_name, ifname, device_id, port_id) or (None, reason).
        """
        sightings = self.fdb_sightings(mac, vlan)
        if not sightings:
            return None, "no FDB sighting"
        cands = []
        seen_ports = set()
        for r in sightings:
            key = (int(r["device_id"]), int(r["port_id"]))
            if key in seen_ports or key in self._infra_ports:
                continue
            seen_ports.add(key)
            if not self.device_name(key[0]) or not self.port_name(key[1]):
                continue
            if self.port_name(int(r["port_id"])).lower().startswith(("po", "port-channel")):
                continue  # port-channels are never edge ports
            cands.append((self._port_load.get(int(r["port_id"]), 99), key))
        if not cands:
            return None, "seen only on uplink/link ports"
        cands.sort()
        best_load, best_key = cands[0]
        if best_load > 8:
            return None, f"least-loaded port still carries {best_load} MACs"
        if len(cands) > 1 and cands[1][0] == best_load:
            return None, "tie between two edge ports - not provable"
        dev_id, port_id = best_key
        return (self.device_name(dev_id), self.port_name(port_id), dev_id, port_id), ""

    def cdp_phones(self):
        """CDP/LLDP neighbors that self-identify as Cisco phones / ATAs.
        Yields dicts: mac, kind ('SEP'|'ATA'), platform, switch, ifname,
        device_id, port_id."""
        out = []
        import re
        pat = re.compile(r"^(SEP|ATA)([0-9A-Fa-f]{12})")
        for lk in self.links:
            rhost = (lk.get("remote_hostname") or "").split(".")[0].upper()
            m = pat.match(rhost)
            plat = lk.get("remote_platform") or ""
            if m:
                out.append({"mac": norm_mac(m.group(2)), "kind": m.group(1),
                            "platform": plat,
                            "switch": self.device_name(lk["local_device_id"]),
                            "ifname": self.port_name(lk["local_port_id"]),
                            "device_id": int(lk["local_device_id"]),
                            "port_id": int(lk["local_port_id"])})
            elif "IP Phone" in plat or "ATA19" in plat:
                out.append({"mac": "", "kind": "SEP" if "ATA" not in plat else "ATA",
                            "platform": plat,
                            "switch": self.device_name(lk["local_device_id"]),
                            "ifname": self.port_name(lk["local_port_id"]),
                            "device_id": int(lk["local_device_id"]),
                            "port_id": int(lk["local_port_id"])})
        return out

    def lldp_neighbors(self):
        """All neighbor links with the local port resolved to names."""
        for lk in self.links:
            yield {
                "remote_hostname": (lk.get("remote_hostname") or ""),
                "remote_platform": (lk.get("remote_platform") or ""),
                "protocol": lk.get("protocol", ""),
                "switch": self.device_name(lk["local_device_id"]),
                "ifname": self.port_name(lk["local_port_id"]),
                "device_id": int(lk["local_device_id"]),
                "port_id": int(lk["local_port_id"]),
            }


# --------------------------------------------------------------------------
# site resolution (shared by the class scripts)
# --------------------------------------------------------------------------

class SiteResolver:
    """
    Resolve a site slug, in the order the evidence is trusted:
      1. the feeding switch's site in NetBox
      2. the site code in the switch hostname (when your switch names
         start with a site code, e.g. SITEA-SW01 -> SITEA)
      3. the addressing plan: when each site owns a second IP octet
         (10.20.x.x = one site, 10.30.x.x = another), learned as a
         majority vote over every addressed device already in NetBox
      4. the per-(octet, VLAN-class) majority, then the ARP reporter's site
    """

    def __init__(self, nb, lnms=None):
        self.nb = nb
        self.lnms = lnms
        self.slugs = set(nb.site_slugs())
        self._site_networks = site_networks(self.slugs)
        self._octet_map = {}
        self._octet_site = {}
        from collections import Counter, defaultdict
        votes = defaultdict(Counter)
        octet_votes = defaultdict(Counter)
        for d in nb.devices:
            ip = (d.get("ip") or "").split("/")[0]
            parts = ip.split(".")
            if len(parts) == 4 and parts[0] == "10":
                octet_votes[parts[1]][d.get("site", "")] += 1
                if parts[2] in ("16", "18"):
                    votes[(parts[1], parts[2])][d.get("site", "")] += 1
        for key, counter in votes.items():
            site, n = counter.most_common(1)[0]
            if site and n >= 3 and n >= 0.6 * sum(counter.values()):
                self._octet_map[key] = site
        for octet, counter in octet_votes.items():
            site, n = counter.most_common(1)[0]
            total = sum(counter.values())
            if site and n >= 3 and n >= 0.6 * total:
                self._octet_site[octet] = site

    def from_switch(self, switch_name):
        if not switch_name:
            return ""
        site = self.nb.device_site(switch_name)
        if site:
            return site
        host = switch_name.split(".")[0].upper()
        # site code = leading letters of the switch name (SITEASW01 -> SITEA)
        code = ""
        for ch in host:
            if ch.isalpha():
                code += ch
            else:
                break
        for cand in (code, code[:-1] if code else ""):
            if cand and cand.lower() in self.slugs:
                return cand.lower()
            if cand and cand in self.slugs:
                return cand
        return ""

    def from_ip(self, ip):
        explicit = mapped_site(ip, self._site_networks)
        if explicit or self._site_networks:
            return explicit  # an explicit deployment map disables legacy inference
        parts = (ip or "").split(".")
        if len(parts) == 4 and parts[0] == "10":
            site = self._octet_site.get(parts[1], "")
            if site:
                return site
            if parts[2] in ("16", "18"):
                return self._octet_map.get((parts[1], parts[2]), "")
        return ""

    def resolve(self, switch_name="", ip="", mac=""):
        switch_site = self.from_switch(switch_name)
        ip_site = self.from_ip(ip)
        if switch_site and ip_site and switch_site != ip_site:
            return ""  # contradictory evidence requires human review
        site = switch_site or ip_site
        if not site and mac and self.lnms is not None:
            # last resort: the switch that reported the ARP entry is the
            # site's own L3 switch - its name carries the site code
            site = self.from_switch(self.lnms.arp_reporter_name(mac))
        return site
