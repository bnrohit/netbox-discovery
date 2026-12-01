#!/usr/bin/env python3
"""
netbox_common.py - shared NetBox helpers for the netbox-discovery scripts.

Design rules (team standing rules, do not change casually):
  * Merge-only: scripts only ever CREATE missing devices/interfaces/IPs/cables.
    They never delete anything and never overwrite fields on existing devices.
  * A device is "already known" if its serial, any interface MAC, or its name
    matches a device already in NetBox.
  * Credentials come from environment variables only (see config.example.env).
    Nothing secret is ever written into this file or any log.

Read modes:
  * API mode      - used when NETBOX_API_TOKEN is set. Talks to the NetBox
                    REST API. Required for --apply.
  * Snapshot mode - fallback when no token is set. Reads JSON snapshot files
                    from NETBOX_SNAPSHOT_DIR (default ./data). Read-only:
                    --apply is refused in this mode. Good for dry-runs.

Environment variables:
  NETBOX_URL           default http://localhost:8000
  NETBOX_API_TOKEN     NetBox API token (needed for API mode / --apply)
  NETBOX_SNAPSHOT_DIR  default <script folder>/data
"""

import argparse
import json
import logging
import os
import sys
from urllib.parse import urljoin, urlsplit
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
DEFAULT_NETBOX_URL = "http://localhost:8000"


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def load_dotenv():
    """Load KEY=VALUE lines from a .env file next to the scripts, if present.
    Real environment variables always win. Keeps us dependency-free."""
    envfile = HERE / ".env"
    if not envfile.exists():
        return
    for line in envfile.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip().strip('"').strip("'")
        os.environ.setdefault(key, val)


def norm_mac(mac):
    """Normalize any MAC representation to 12 lowercase hex chars, or ''."""
    if not mac:
        return ""
    m = "".join(c for c in str(mac) if c in "0123456789abcdefABCDEF").lower()
    return m if len(m) == 12 else ""


def fmt_mac(mac):
    """Format a normalized MAC the way NetBox displays it: AA:BB:CC:DD:EE:FF."""
    m = norm_mac(mac)
    return ":".join(m[i:i + 2] for i in range(0, 12, 2)).upper() if m else ""


def setup_logging(name):
    """Log to stdout and to logs/<name>.log next to the scripts."""
    load_dotenv()
    logdir = HERE / "logs"
    logdir.mkdir(exist_ok=True)
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S")
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    fh = logging.FileHandler(logdir / f"{name}.log")
    fh.setFormatter(fmt)
    logger.handlers = [sh, fh]
    return logger


def add_common_args(parser):
    parser.add_argument("--apply", action="store_true",
                        help="actually write to NetBox (default is dry-run: write nothing)")
    parser.add_argument("--limit", type=int, default=0,
                        help="stop after N new devices (testing aid; 0 = no limit)")
    return parser


# --------------------------------------------------------------------------
# NetBox client (API mode + snapshot mode)
# --------------------------------------------------------------------------

class NetBoxError(Exception):
    pass


class NetBox:
    def __init__(self, apply=False, logger=None):
        load_dotenv()
        self.log = logger or logging.getLogger("netbox")
        self.apply = apply
        self.url = os.environ.get("NETBOX_URL", DEFAULT_NETBOX_URL).rstrip("/")
        self.token = os.environ.get("NETBOX_API_TOKEN", "").strip()
        self.mode = "api" if self.token else "snapshot"
        self.snapdir = Path(os.environ.get("NETBOX_SNAPSHOT_DIR", HERE / "data"))
        self.session = requests.Session()
        if self.token:
            # NetBox v2 tokens (nbt_...) authenticate with the Bearer
            # scheme; v1 tokens use Token. v2 is the current upstream
            # standard - prefer it when creating tokens.
            scheme = "Bearer" if self.token.startswith("nbt_") else "Token"
            self.session.headers.update({
                "Authorization": f"{scheme} {self.token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            })
        # indexes (filled by _load)
        self.devices = []            # list of dicts: name, serial, site, role, type, mfr, status, ip
        self.by_serial = {}
        self.by_mac = {}
        self.mac_owners = {}
        self.by_name = {}
        self.by_ip = {}
        self.sites = []              # list of dicts: id, name, slug
        self.connections = {}        # device name (lower) -> list of (peer_dev, peer_term, my_term)
        self._resolver_cache = {}
        self._load()

    # ---------------- loading ----------------

    def _load(self):
        if self.mode == "api":
            self._load_api()
        else:
            self._load_snapshot()

    def _api_get_all(self, path, params=None):
        out, url = [], f"{self.url}/api{path}"
        params = dict(params or {})
        params.setdefault("limit", 200)
        seen = set()
        base = urlsplit(self.url)
        while url:
            url = urljoin(self.url + "/", url)
            parsed = urlsplit(url)
            if (parsed.scheme, parsed.netloc) != (base.scheme, base.netloc):
                raise NetBoxError("Refusing cross-origin NetBox pagination")
            if url in seen:
                raise NetBoxError("NetBox pagination loop detected")
            seen.add(url)
            r = self.session.get(url, params=params, timeout=(10, 60), allow_redirects=False)
            if 300 <= r.status_code < 400:
                raise NetBoxError("Unexpected NetBox API redirect; check NETBOX_URL")
            if r.status_code == 403:
                raise NetBoxError(
                    "NetBox API returned 403 - the token is missing or has no "
                    "permission. Check NETBOX_API_TOKEN (see README).")
            r.raise_for_status()
            data = r.json()
            out.extend(data.get("results", []))
            url = data.get("next")
            params = {}
        return out

    def _load_api(self):
        self.sites = [{"id": s["id"], "name": s["name"], "slug": s["slug"]}
                      for s in self._api_get_all("/dcim/sites/")]
        for d in self._api_get_all("/dcim/devices/"):
            ip = ""
            if d.get("primary_ip4"):
                ip = d["primary_ip4"].get("address", "")
            self.devices.append({
                "id": d["id"], "name": d["name"], "serial": d.get("serial") or "",
                "site": (d.get("site") or {}).get("slug", ""),
                "role": (d.get("role") or {}).get("slug", ""),
                "type": (d.get("device_type") or {}).get("model", ""),
                "mfr": ((d.get("device_type") or {}).get("manufacturer") or {}).get("slug", ""),
                "status": (d.get("status") or {}).get("value", ""),
                "ip": ip,
                "rack": (d.get("rack") or {}).get("name", ""),
                "location": (d.get("location") or {}).get("name", ""),
                "custom_fields": d.get("custom_fields") or {},
            })
        for m in self._api_get_all("/dcim/mac-addresses/"):
            obj = m.get("assigned_object") or {}
            # mac-addresses list does not embed the parent device; resolve via interface
            self.by_mac.setdefault(norm_mac(m.get("mac_address")), None)
            if obj.get("device"):
                self._record_mac(m.get("mac_address"), obj["device"].get("name", ""))
        self._index_devices()
        # connections (interface-to-interface cables only)
        for c in self._api_get_all("/dcim/cables/"):
            terms = []
            for side in ("a_terminations", "b_terminations"):
                for t in c.get(side, []) or []:
                    if t.get("object_type") == "dcim.interface" and t.get("object"):
                        terms.append((t["object"].get("device", {}).get("name", ""),
                                      t["object"].get("name", "")))
            if len(terms) == 2:
                (d1, i1), (d2, i2) = terms
                self.connections.setdefault(d1.lower(), []).append((d2, i2, i1))
                self.connections.setdefault(d2.lower(), []).append((d1, i1, i2))

    def _load_snapshot(self):
        dev_file = self.snapdir / "nb_devices.jsonl"
        if not dev_file.exists():
            raise NetBoxError(
                f"Snapshot not found: {dev_file}. Either set NETBOX_API_TOKEN "
                "or refresh the snapshots (see README 'Snapshot mode').")
        for line in dev_file.read_text().splitlines():
            if line.strip():
                d = json.loads(line)
                d["name"] = d.get("name") or ""
                d["serial"] = d.get("serial") or ""
                self.devices.append(d)
        mac_file = self.snapdir / "nb_macs.jsonl"
        name_by_id = {d["id"]: d["name"] for d in self.devices if "id" in d}
        if mac_file.exists():
            for line in mac_file.read_text().splitlines():
                if not line.strip():
                    continue
                row = json.loads(line)
                nm = name_by_id.get(row.get("device_id"))
                if nm:
                    self._record_mac(row.get("mac"), nm)
        site_file = self.snapdir / "nb_sites.jsonl"
        if site_file.exists():
            for line in site_file.read_text().splitlines():
                if line.strip():
                    self.sites.append(json.loads(line))
        else:
            seen = {}
            for d in self.devices:
                seen.setdefault(d.get("site", ""), {"id": None, "name": d.get("site", ""), "slug": d.get("site", "")})
            self.sites = list(seen.values())
        ct_file = self.snapdir / "nb_cableterms.jsonl"
        if ct_file.exists():
            by_cable = {}
            for line in ct_file.read_text().splitlines():
                if not line.strip():
                    continue
                row = json.loads(line)
                if row.get("kind") == "interface" and row.get("dev"):
                    by_cable.setdefault(row["cable"], []).append((row["dev"], row["term"]))
            for ends in by_cable.values():
                if len(ends) == 2:
                    (d1, i1), (d2, i2) = ends
                    self.connections.setdefault(d1.lower(), []).append((d2, i2, i1))
                    self.connections.setdefault(d2.lower(), []).append((d1, i1, i2))
        self._index_devices()

    def _record_mac(self, mac, name):
        key = norm_mac(mac)
        if key and name:
            self.mac_owners.setdefault(key, set()).add(name)
            self.by_mac[key] = name

    def _index_devices(self):
        self._device_sites = {}
        self.identity_conflicts = set()
        owners = {}
        for d in self.devices:
            name = (d.get("name") or "").strip()
            for kind, value in (("serial", (d.get("serial") or "").strip().upper()),
                                ("name", name.lower()),
                                ("ip", (d.get("ip") or "").split("/")[0])):
                if value:
                    owners.setdefault((kind, value), []).append(name)
            if name:
                self._device_sites.setdefault(name.lower(), set()).add(d.get("site", ""))
            if d.get("serial"):
                self.by_serial[d["serial"].strip().upper()] = d["name"]
            if d.get("name"):
                self.by_name[d["name"].strip().lower()] = d["name"]
            if d.get("ip"):
                self.by_ip[d["ip"].split("/")[0]] = d["name"]
        self.identity_conflicts = {key for key, names in owners.items() if len(names) > 1}
        self.identity_conflicts.update(("mac", key) for key, names in self.mac_owners.items() if len(names) > 1)
        # in API mode by_mac values may be None placeholders; drop those
        self.by_mac = {k: v for k, v in self.by_mac.items() if k and v}

    # ---------------- lookups ----------------

    def site_slugs(self):
        return [s["slug"] for s in self.sites]

    def find_existing(self, serial=None, mac=None, name=None):
        """Return the NetBox device name if this device is already known."""
        matches = set()
        for kind, key, index in (
            ("serial", (serial or "").strip().upper(), self.by_serial),
            ("mac", norm_mac(mac), self.by_mac),
            ("name", (name or "").strip().lower(), self.by_name),
        ):
            if key and key in index:
                matches.add(index[key])
            if key and (kind, key) in self.identity_conflicts:
                self.log.warning("Ambiguous %s identity; candidate is not safe to add", kind)
                return "[ambiguous identity — review conflicts]"
        if len(matches) > 1:
            self.log.warning("Conflicting identity evidence; candidate is not safe to add")
            return "[conflicting identity — review conflicts]"
        return next(iter(matches)) if matches else None

    def device_site(self, name):
        sites = self._device_sites.get((name or "").strip().lower(), set())
        return next(iter(sites)) if len(sites) == 1 else ""

    def connection_for(self, name):
        """Existing cabled connection(s) for a device: [(peer_dev, peer_if, my_if)]"""
        return self.connections.get((name or "").lower(), [])

    # ---------------- API resolvers (apply mode) ----------------

    def _resolve(self, kind, path, params, label):
        if kind in self._resolver_cache:
            return self._resolver_cache[kind]
        rows = self._api_get_all(path, params)
        if len(rows) > 1:
            raise NetBoxError(f"Ambiguous {label}: multiple matches for {params}")
        if not rows:
            raise NetBoxError(f"NetBox has no {label} matching {params}. "
                              "Create it in NetBox first (see README), then re-run.")
        self._resolver_cache[kind] = rows[0]["id"]
        return rows[0]["id"]

    def site_id(self, slug):
        return self._resolve(f"site:{slug}", "/dcim/sites/", {"slug": slug}, "site")

    def role_id(self, slug):
        return self._resolve(f"role:{slug}", "/dcim/device-roles/", {"slug": slug}, "device role")

    def type_id(self, model):
        return self._resolve(f"type:{model}", "/dcim/device-types/", {"model__ie": model}, "device type")

    # ---------------- writes (apply mode only) ----------------

    def _api_post(self, path, payload):
        if not self.apply or self.mode != "api":
            raise NetBoxError("Write blocked: explicit apply mode required")
        r = self.session.post(f"{self.url}/api{path}", json=payload, timeout=(10, 60), allow_redirects=False)
        if r.status_code not in (200, 201):
            raise NetBoxError(f"POST {path} -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    def _api_patch(self, path, payload):
        if not self.apply or self.mode != "api":
            raise NetBoxError("Write blocked: explicit apply mode required")
        r = self.session.patch(f"{self.url}/api{path}", json=payload, timeout=(10, 60), allow_redirects=False)
        if r.status_code not in (200, 201):
            raise NetBoxError(f"PATCH {path} -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    def _find_interface(self, device_id, ifname):
        rows = self._api_get_all("/dcim/interfaces/", {"device_id": device_id, "name": ifname})
        return rows[0] if rows else None

    def _find_device_id(self, name):
        rows = self._api_get_all("/dcim/devices/", {"name": name})
        if len(rows) > 1:
            raise NetBoxError("Ambiguous device name; use a unique NetBox device")
        return rows[0]["id"] if rows else None

    def create_device(self, cand):
        """Create device + eth0 interface (+MAC) + primary IP + cable.
        cand keys: name, type_model, role_slug, site_slug, serial, mac, ip,
                   ip_prefix_len, comments, cable=(switch_name, switch_ifname)
        Only called in --apply + API mode. Merge-only: caller checked existence.
        """
        if self.mode != "api":
            raise NetBoxError("Writes need API mode (NETBOX_API_TOKEN). Snapshot mode is read-only.")
        if self.find_existing(serial=cand.get("serial"), mac=cand.get("mac"), name=cand.get("name")):
            raise NetBoxError("Candidate identity already exists; review before adding")
        ip = (cand.get("ip") or "").split("/")[0]
        if ip and ip in self.by_ip:
            raise NetBoxError("Candidate IP already belongs to another recorded device")
        dev = self._api_post("/dcim/devices/", {
            "name": cand["name"],
            "device_type": self.type_id(cand["type_model"]),
            "role": self.role_id(cand["role_slug"]),
            "site": self.site_id(cand["site_slug"]),
            "serial": cand.get("serial") or "",
            "status": "active",
            "comments": cand.get("comments", ""),
        })
        dev_id = dev["id"]
        iface = self._api_post("/dcim/interfaces/", {
            "device": dev_id, "name": cand.get("interface", "eth0"),
            "type": "1000base-t",
        })
        if cand.get("mac"):
            try:
                self._api_post("/dcim/mac-addresses/", {
                    "mac_address": fmt_mac(cand["mac"]),
                    "assigned_object_type": "dcim.interface",
                    "assigned_object_id": iface["id"],
                })
            except NetBoxError as e:
                self.log.warning("MAC add for %s: %s", cand["name"], e)
        if cand.get("ip"):
            plen = cand.get("ip_prefix_len", 24)
            ipobj = self._api_post("/ipam/ip-addresses/", {
                "address": f"{cand['ip']}/{plen}",
                "assigned_object_type": "dcim.interface",
                "assigned_object_id": iface["id"],
                "status": "active",
            })
            self._api_patch(f"/dcim/devices/{dev_id}/", {"primary_ip4": ipobj["id"]})
        if cand.get("cable"):
            sw_name, sw_if = cand["cable"]
            sw_id = self._find_device_id(sw_name)
            if not sw_id:
                self.log.warning("cable skipped for %s: switch %s not in NetBox", cand["name"], sw_name)
            else:
                sw_iface = self._find_interface(sw_id, sw_if)
                if not sw_iface:
                    self.log.warning("cable skipped for %s: %s has no interface %s in NetBox",
                                     cand["name"], sw_name, sw_if)
                else:
                    self._api_post("/dcim/cables/", {
                        "a_terminations": [{"object_type": "dcim.interface", "object_id": sw_iface["id"]}],
                        "b_terminations": [{"object_type": "dcim.interface", "object_id": iface["id"]}],
                        "status": "connected",
                    })
        # keep local indexes honest for the rest of this run
        self.devices.append({"id": dev_id, "name": cand["name"], "serial": cand.get("serial") or "",
                             "site": cand["site_slug"], "role": cand["role_slug"],
                             "type": cand["type_model"], "mfr": "", "status": "active",
                             "ip": cand.get("ip", "")})
        self._index_devices()
        if cand.get("mac"):
            self._record_mac(cand["mac"], cand["name"])
        return dev_id


# --------------------------------------------------------------------------
# run bookkeeping shared by the discovery scripts
# --------------------------------------------------------------------------

class RunBook:
    """Collects per-script results and prints a consistent summary."""

    def __init__(self, logger, apply, mode):
        self.log = logger
        self.apply = apply
        self.mode = mode
        self.seen = 0
        self.existing = 0
        self.new = []          # candidate dicts (planned or created)
        self.skipped = []      # (label, reason)
        self.errors = []

    def plan_or_create(self, nb, cand):
        """Dry-run: record the plan. Apply: write it. Returns 'new'."""
        if self.apply:
            nb.create_device(cand)
            self.log.info("CREATED %s", describe(cand))
        else:
            self.log.info("WOULD ADD %s", describe(cand))
        self.new.append(cand)
        return "new"

    def summary(self, title):
        self.log.info("---- %s ----", title)
        self.log.info("mode: %s (%s)", "APPLY" if self.apply else "DRY-RUN", self.mode)
        self.log.info("seen: %d | already in NetBox: %d | new: %d | skipped: %d | errors: %d",
                      self.seen, self.existing, len(self.new), len(self.skipped), len(self.errors))
        for label, reason in self.skipped[:20]:
            self.log.info("skipped: %s (%s)", label, reason)
        if len(self.skipped) > 20:
            self.log.info("... and %d more skipped (see log file)", len(self.skipped) - 20)
        for e in self.errors[:10]:
            self.log.info("error: %s", e)


def describe(cand):
    parts = [cand.get("name", "?"),
             f"site={cand.get('site_slug', '?')}",
             f"type={cand.get('type_model', '?')}"]
    if cand.get("serial"):
        parts.append(f"serial={cand['serial']}")
    if cand.get("mac"):
        parts.append(f"mac={fmt_mac(cand['mac'])}")
    if cand.get("ip"):
        parts.append(f"ip={cand['ip']}")
    if cand.get("cable"):
        parts.append(f"connected={cand['cable'][0]} {cand['cable'][1]}")
    return " ".join(parts)


def fail_and_exit(logger, msg, code=2):
    logger.error(msg)
    sys.exit(code)
