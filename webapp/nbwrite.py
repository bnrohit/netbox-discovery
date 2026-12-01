#!/usr/bin/env python3
"""
nbwrite.py - the web app's ONLY NetBox write paths besides the discovery
scripts' --apply: field-verification writes. Run with the scripts venv.

  set-location <device-name> <room>   write the device's Location in
                                      NetBox (find-or-create the Location
                                      under the device's site).
  attach-photo <device-name> <file>   attach an image to the device's
                                      NetBox record (extras attachment).
  photos <device-name>                count image attachments on a record.

Requires API mode (NETBOX_API_TOKEN). Prints ONE JSON line as the last
line of stdout: {"ok": true} or {"ok": false, "error": "..."}.
"""
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
sys.path.insert(0, str(SCRIPTS))
os.chdir(str(SCRIPTS))

from netbox_common import NetBox  # noqa: E402


def slugify(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "room"


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        if cmd not in {"set-location", "attach-photo", "photos"} or len(sys.argv) != (3 if cmd == "photos" else 4):
            raise ValueError("Invalid field-verification command or argument count")
        nb = NetBox(apply=cmd != "photos")
        if nb.mode != "api":
            print(json.dumps({"ok": False,
                              "error": "NetBox API token not configured"}))
            return 0
        if cmd == "set-location":
            name, room = sys.argv[2].strip(), sys.argv[3].strip()
            if not name or not room or len(room) > 100:
                raise ValueError("Device and valid room required")
            dev_id = nb._find_device_id(name)
            if not dev_id:
                print(json.dumps({"ok": False,
                                  "error": "device not found in NetBox"}))
                return 0
            site_slug = nb.device_site(name)
            site_id = nb.site_id(site_slug)
            rows = nb._api_get_all("/dcim/locations/",
                                   {"name": room, "site_id": site_id})
            if len(rows) > 1:
                raise ValueError("Ambiguous room name; no changes made")
            if rows:
                loc_id = rows[0]["id"]
            else:
                loc = nb._api_post("/dcim/locations/",
                                   {"name": room, "slug": slugify(room),
                                    "site": site_id, "status": "active"})
                loc_id = loc["id"]
            nb._api_patch("/dcim/devices/%d/" % dev_id,
                          {"location": loc_id})
            print(json.dumps({"ok": True, "location_id": loc_id}))
            return 0
        if cmd == "attach-photo":
            name, path = sys.argv[2], sys.argv[3]
            dev_id = nb._find_device_id(name)
            if not dev_id:
                print(json.dumps({"ok": False,
                                  "error": "device not found in NetBox"}))
                return 0
            with open(path, "rb") as fh:
                r = nb.session.post(
                    nb.url + "/api/extras/image-attachments/",
                    files={"image": (os.path.basename(path), fh)},
                    data={"object_type": "dcim.device",
                          "object_id": str(dev_id),
                          "name": os.path.basename(path)}, timeout=120, allow_redirects=False)
            if r.status_code not in (200, 201):
                print(json.dumps({"ok": False,
                                  "error": "HTTP %d: %s"
                                           % (r.status_code, r.text[:200])}))
                return 0
            print(json.dumps({"ok": True}))
            return 0
        if cmd == "photos":
            name = sys.argv[2]
            dev_id = nb._find_device_id(name)
            if not dev_id:
                print(json.dumps({"ok": False,
                                  "error": "device not found in NetBox"}))
                return 0
            rows = nb._api_get_all(
                "/extras/image-attachments/",
                {"object_type": "dcim.device", "object_id": dev_id})
            print(json.dumps({"ok": True, "count": len(rows)}))
            return 0
        print(json.dumps({"ok": False, "error": "unknown command"}))
        return 0
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)[:300]}))
        return 0


if __name__ == "__main__":
    sys.exit(main())
