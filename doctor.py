#!/usr/bin/env python3
"""Offline setup checks. Never prints credential values or calls remote APIs."""
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    values = {}
    envfile = ROOT / ".env"
    if envfile.is_file():
        for line in envfile.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip().startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip("'").strip('"')
    def configured(key):
        value = os.environ.get(key, values.get(key, "")).strip()
        return bool(value and value.lower() not in {"change-me", "your-token", "placeholder"} and "<" not in value)
    checks = [
        ("Python >= 3.11", sys.version_info >= (3, 11)),
        ("Local .env exists or NetBox URL is configured", envfile.is_file() or configured("NETBOX_URL")),
        ("NetBox API token or device snapshot present", configured("NETBOX_API_TOKEN") or
         (Path(os.environ.get("NETBOX_SNAPSHOT_DIR", values.get("NETBOX_SNAPSHOT_DIR", str(ROOT / "data")))) / "nb_devices.jsonl").is_file()),
        ("LibreNMS API token or device snapshot present", configured("LIBRENMS_API_TOKEN") or
         (Path(os.environ.get("LIBRENMS_SNAPSHOT_DIR", values.get("LIBRENMS_SNAPSHOT_DIR", str(ROOT / "data")))) / "lnms_devices.json").is_file()),
        ("Collector requests library", importlib.util.find_spec("requests") is not None),
        ("Excel openpyxl library", importlib.util.find_spec("openpyxl") is not None),
        ("Optional nmap executable", shutil.which("nmap") is not None),
    ]
    if envfile.is_file() and os.name == "posix":
        checks.append((".env accessible only to owner", envfile.stat().st_mode & 0o077 == 0))
    ca = os.environ.get("LIBRENMS_CA_BUNDLE", values.get("LIBRENMS_CA_BUNDLE", ""))
    if ca:
        checks.append(("Configured LibreNMS CA file exists", Path(ca).is_file()))
    for label, ok in checks:
        print(f"{'OK' if ok else 'CHECK':5} {label}")
    print("\nOffline checks only: no authentication, scan, write or live connectivity test performed.")
    return 0 if all(ok for label, ok in checks if not label.startswith("Optional")) else 1


if __name__ == "__main__":
    sys.exit(main())
