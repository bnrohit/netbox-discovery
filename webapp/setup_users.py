#!/usr/bin/env python3
"""One-time setup: create the web app's login accounts (admin, admin2,
operator - edit the list below to match your team) with random temporary
passwords. Hashes go to users.json; the temporary
passwords go ONLY to INITIAL-CREDENTIALS.txt (mode 600) in this folder.
Refuses to run if users.json already exists."""
import json
import secrets
import sys
from datetime import datetime
from pathlib import Path

from werkzeug.security import generate_password_hash

BASE = Path(__file__).resolve().parent
USERS_FILE = BASE / "users.json"
CRED_FILE = BASE / "INITIAL-CREDENTIALS.txt"

if USERS_FILE.exists():
    print("users.json already exists - refusing to overwrite.")
    sys.exit(1)

users = {}
lines = [
    "NetBox Discovery web app - initial logins",
    "Created: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    "URL: https://<your-server>:8080 (the address you serve the app on)",
    "Each person should log in and change their password right away",
    "(Change password link at the top of the page).",
    "",
]
for name in ["admin", "admin2", "operator"]:
    pw = secrets.token_urlsafe(12)
    users[name] = generate_password_hash(pw)
    lines.append("%s: %s" % (name, pw))

USERS_FILE.write_text(json.dumps(users, indent=1))
USERS_FILE.chmod(0o600)
CRED_FILE.write_text("\n".join(lines) + "\n")
CRED_FILE.chmod(0o600)
print("Created accounts:", ", ".join(users))
print("Temporary passwords written to", CRED_FILE, "(mode 600)")
