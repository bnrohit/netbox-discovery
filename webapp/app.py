#!/usr/bin/env python3
"""
NetBox Discovery web app - team front end for the discovery scripts in
the parent folder.

Features: reconciliation, conflicts, coverage, LLDP map, nmap sweeps,
device info pulls (find -> login -> info), run tracking + Changes,
field-verification pages (writes go to NetBox itself, token-gated), Admin
settings/user management, account recovery, hardening (WSGI + TLS).

Rules that do not change: scans are dry-runs; NetBox writes happen only
through the scripts' --apply or the token-gated write helpers; the app
keeps NO data of record for rooms/photos - NetBox is the record, the
app's History is an audit log only. Secrets live only in the scripts'
.env (mode 600) and are never displayed or logged.
"""

import hashlib
import ipaddress
import json
import os
import re
import secrets
import smtplib
import subprocess
import threading
import time
from datetime import datetime
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

from flask import (Flask, flash, get_flashed_messages, redirect,
                   render_template_string, request, send_file, session,
                   url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent            # .../netbox-discovery/webapp
SCRIPTS = BASE.parent                              # .../netbox-discovery
SCRIPTS_PY = SCRIPTS / ".venv" / "bin" / "python"
USERS_FILE = BASE / "users.json"
SECRET_FILE = BASE / "secret_key.txt"
HISTORY_FILE = BASE / "history.jsonl"
META_FILE = BASE / "settings_meta.json"
RUNS_DIR = BASE / "runs"
DOWNLOADS = BASE / "downloads"
CERT_FILE = BASE / "tls" / "cert.pem"
KEY_FILE = BASE / "tls" / "key.pem"
DOWNLOADS.mkdir(exist_ok=True)
RUNS_DIR.mkdir(exist_ok=True)

COLLECTORS = {
    "meraki":   {"title": "Meraki switches & APs",    "script": "discover_meraki.py"},
    "xiq": {"title": "ExtremeCloud IQ APs", "script": "discover_xiq.py"},
    "cameras":  {"title": "IP cameras",               "script": "discover_cameras.py"},
    "phones":   {"title": "Cisco phones & ATAs",      "script": "discover_phones.py"},
    "speakers": {"title": "Axis speakers / paging",   "script": "discover_speakers.py"},
}
# which NetBox population each collector is reconciled against
COLLECTOR_ROLES = {
    "meraki": None,          # special: Meraki-manufacturer devices
    "cameras": {"security"},
    "phones": {"voice"},
    "speakers": {"intercom-paging"},
}
SUMMARY_RE = re.compile(
    r"seen: (\d+) \| already in NetBox: (\d+) \| new: (\d+) \| "
    r"skipped: (\d+) \| errors: (\d+)")
EXCEL_RE = re.compile(r"wrote (\S+\.xlsx) \((\d+) site sheets, (\d+) devices\)")
VERIFIED_RE = re.compile(r"VERIFIED live: (\d+) \| differences: (\d+) \| "
                         r"site sheets: (\d+)")
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \w+ ")
JOB_TIMEOUT = 1800
# Password-reset mail: set SMTP_RELAY / MAIL_FROM in the environment or
# the scripts' .env (the forgot-password flow reads them via env_value()).
# The fallbacks below are inert placeholders.
SMTP_RELAY = os.environ.get("SMTP_RELAY", "127.0.0.1")
MAIL_FROM = os.environ.get("MAIL_FROM", "netbox-discovery@example.com")
IDLE_TIMEOUT = 8 * 3600
LOCK_AFTER = 5
LOCK_MINUTES = 15
MIN_PASSWORD = 10

# Admin-page settings: (env key, label, is_secret). Values are WRITE-ONLY:
# the page shows Set / Not set plus who/when last changed them, never a value.
SETTINGS = [
    ("MERAKI_API_KEY", "Meraki API key", True),
    ("XIQ_API_TOKEN", "ExtremeCloud IQ API token (AP inventory)", True),
    ("NETBOX_API_TOKEN", "NetBox API token (enables Add / room writes / photo uploads)", True),
    ("CISCO_NWADMIN_USERNAME", "Cisco device login - username (nwadmin class)", False),
    ("CISCO_NWADMIN_PASSWORD", "Cisco device login - password (nwadmin class)", True),
    ("CISCO_OLD_USERNAME", "Old-switch login - username (ciscoworks class)", False),
    ("CISCO_OLD_PASSWORD", "Old-switch login - password (ciscoworks class)", True),
    ("LINUX_USERNAME", "Linux host login - username (root class)", False),
    ("LINUX_PASSWORD", "Linux host login - password (root class)", True),
    ("LIBRENMS_URL", "LibreNMS URL", False),
    ("LIBRENMS_API_TOKEN", "LibreNMS API token", True),
]
SETTING_KEYS = {k for k, _l, _s in SETTINGS}

DEVICE_CLASSES = {
    "cisco": {"title": "Cisco switch (nwadmin)", "user": "CISCO_NWADMIN_USERNAME",
              "pw": "CISCO_NWADMIN_PASSWORD", "kind": "ios"},
    "old":   {"title": "Old Cisco switch (ciscoworks)", "user": "CISCO_OLD_USERNAME",
              "pw": "CISCO_OLD_PASSWORD", "kind": "ios"},
    "linux": {"title": "Linux host (root)", "user": "LINUX_USERNAME",
              "pw": "LINUX_PASSWORD", "kind": "linux"},
}

app = Flask(__name__)


def _secret_key():
    if SECRET_FILE.exists():
        return SECRET_FILE.read_text().strip()
    key = os.urandom(32).hex()
    SECRET_FILE.write_text(key)
    SECRET_FILE.chmod(0o600)
    return key


app.secret_key = _secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=IDLE_TIMEOUT,
)


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    return resp


# ---------------------------------------------------------------------------
# .env access (presence + writes for the Admin page; values never displayed)
# ---------------------------------------------------------------------------

def read_env_file():
    """Ordered {key: value} parsed from the scripts' .env (fresh each call)."""
    out = {}
    envf = SCRIPTS / ".env"
    if envf.exists():
        try:
            for line in envf.read_text(errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                out[k.strip()] = v.strip().strip('"').strip("'")
        except OSError:
            pass
    return out


def env_value(name):
    v = os.environ.get(name)
    if v:
        return v
    return read_env_file().get(name, "")


def write_env_file(values):
    """Rewrite .env preserving unknown keys; chmod 600; atomic replace."""
    envf = SCRIPTS / ".env"
    tmp = SCRIPTS / ".env.tmp"
    lines = ["# netbox-discovery configuration (managed via the web "
             "app Admin page)."]
    for k in sorted(values):
        v = values[k]
        if any(c in v for c in ('"', "'", " ", "#")):
            v = '"%s"' % v.replace('"', "")
        lines.append("%s=%s" % (k, v))
    tmp.write_text("\n".join(lines) + "\n")
    tmp.chmod(0o600)
    tmp.replace(envf)
    envf.chmod(0o600)


def token_configured():
    v = env_value("NETBOX_API_TOKEN")
    low = v.lower()
    return len(v) >= 10 and "<" not in v and "paste" not in low \
        and "your" not in low and "example" not in low


def netbox_auth_check(token):
    """Live, READ-ONLY check of a NetBox API token against the configured
    NETBOX_URL (the same base every write path uses). Authenticates via
    GET /api/users/users/me/; write capability is read from the token's
    own record when the API exposes it. Never creates or modifies
    anything in NetBox. The result never contains the token."""
    import ssl as _ssl
    import urllib.error
    import urllib.request
    base = (env_value("NETBOX_URL")
            or "http://localhost:8000").rstrip("/")
    ctx = _ssl._create_unverified_context() \
        if base.startswith("https") else None

    def get(path):
        # NetBox v2 tokens (nbt_...) authenticate with the Bearer scheme;
        # v1 tokens (and everything else) with the Token scheme.
        scheme = "Bearer" if token.startswith("nbt_") else "Token"
        req = urllib.request.Request(base + path, headers={
            "Authorization": "%s %s" % (scheme, token),
            "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=12, context=ctx) as r:
            return json.loads(r.read().decode("utf-8", "replace"))

    try:
        me = get("/api/users/users/me/")
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", "replace")[:200]
        except Exception:
            pass
        return {"ok": False,
                "error": "HTTP %d: %s" % (e.code, body.strip())}
    except Exception as e:
        return {"ok": False,
                "error": "%s: %s" % (type(e).__name__, str(e)[:160])}
    res = {"ok": True, "user": me.get("username", "?"),
           "write": "unknown (not exposed read-only)"}
    if me.get("is_superuser"):
        res["write"] = "yes (superuser)"
        return res
    try:
        toks = get("/api/users/tokens/")
        rows = toks.get("results",
                        toks if isinstance(toks, list) else [])
        mine = None
        for t in rows:
            if t.get("key") and t["key"] == token:
                mine = t
                break
        if mine is None and len(rows) == 1:
            mine = rows[0]
        if mine is not None:
            res["write"] = "yes" if mine.get("write_enabled") \
                else "no (read-only token)"
    except Exception:
        pass
    return res


def meraki_configured():
    return len(env_value("MERAKI_API_KEY")) >= 10


def load_meta():
    try:
        return json.loads(META_FILE.read_text())
    except Exception:
        return {}


def save_meta(meta):
    META_FILE.write_text(json.dumps(meta, indent=1))
    META_FILE.chmod(0o600)


# ---------------------------------------------------------------------------
# users (v2 records: role, email, lockout, recovery, session version)
# ---------------------------------------------------------------------------

# Defaults applied when upgrading bare-hash (v1) user records created by
# setup_users.py. Edit to match the accounts you create there.
DEFAULT_ROLES = {"admin": "admin", "admin2": "admin", "operator": "operator"}
DEFAULT_EMAILS = {}


def load_users():
    try:
        raw = json.loads(USERS_FILE.read_text())
    except Exception:
        return {}
    users = {}
    changed = False
    for name, rec in raw.items():
        if isinstance(rec, str):  # v1 record: bare password hash
            rec = {"hash": rec}
            changed = True
        full = {
            "hash": rec.get("hash", ""),
            "role": rec.get("role") or DEFAULT_ROLES.get(name, "operator"),
            "email": rec.get("email", DEFAULT_EMAILS.get(name, "")),
            "disabled": bool(rec.get("disabled", False)),
            "must_change": bool(rec.get("must_change", True)),
            "last_login": rec.get("last_login", ""),
            "last_ip": rec.get("last_ip", ""),
            "fails": int(rec.get("fails", 0)),
            "locked_until": float(rec.get("locked_until", 0)),
            "sv": int(rec.get("sv", 1)),
            "reset": rec.get("reset"),
        }
        if full != rec:
            changed = True
        users[name] = full
    if changed:
        save_users(users)
    return users


def save_users(users):
    USERS_FILE.write_text(json.dumps(users, indent=1))
    USERS_FILE.chmod(0o600)


def is_admin():
    users = load_users()
    rec = users.get(session.get("user", ""))
    return bool(rec and rec.get("role") == "admin" and not rec.get("disabled"))


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        name = session.get("user")
        if not name:
            return redirect(url_for("login"))
        users = load_users()
        rec = users.get(name)
        if not rec or rec.get("disabled") or session.get("sv") != rec.get("sv"):
            session.clear()
            return redirect(url_for("login"))
        now = time.time()
        if now - float(session.get("seen", 0)) > IDLE_TIMEOUT:
            session.clear()
            return redirect(url_for("login"))
        session["seen"] = now
        if rec.get("must_change") and request.endpoint not in (
                "change_password", "logout"):
            return redirect(url_for("change_password"))
        return f(*a, **kw)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not is_admin():
            return ("Forbidden - admins only.", 403)
        return f(*a, **kw)
    return login_required(wrapper)


# ---------------------------------------------------------------------------
# history / audit
# ---------------------------------------------------------------------------

def append_history(entry):
    with open(HISTORY_FILE, "a") as fh:
        fh.write(json.dumps(entry) + "\n")


def audit(action, **kw):
    try:
        sess_user = session.get("user", "")
    except Exception:  # job threads have no request context
        sess_user = ""
    entry = {"ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
             "user": sess_user or kw.pop("user", ""),
             "action": action}
    entry.update(kw)
    append_history(entry)


def read_history(limit=200):
    rows = []
    if HISTORY_FILE.exists():
        for line in HISTORY_FILE.read_text(errors="replace").splitlines():
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except Exception:
                    pass
    rows.reverse()
    return rows[:limit]


def last_scan(collector):
    for row in read_history(500):
        if row.get("action") == "scan" and collector in row.get("summaries", {}):
            return row
    return None


def last_excel():
    for row in read_history(500):
        if row.get("action") in ("excel", "excel_verified"):
            return row
    return None


# ---------------------------------------------------------------------------
# data helpers (nbdata.py via the scripts venv; cached briefly)
# ---------------------------------------------------------------------------

_state_cache = {"at": 0, "data": None}
_lldp_cache = {"at": 0, "data": None}


def run_nbdata(cmd, arg=None, cache=None, ttl=120):
    if cache is not None and time.time() - cache["at"] < ttl \
            and cache["data"] is not None:
        return cache["data"]
    cmdline = [str(SCRIPTS_PY), str(BASE / "nbdata.py"), cmd]
    if arg:
        cmdline.append(arg)
    try:
        out = subprocess.run(cmdline, capture_output=True, text=True,
                             timeout=300)
        data = json.loads(out.stdout) if out.returncode == 0 else None
    except Exception:
        data = None
    if cache is not None and data is not None:
        cache["at"] = time.time()
        cache["data"] = data
    return data


def get_state():
    return run_nbdata("state", cache=_state_cache)


def get_lldp():
    return run_nbdata("lldp", cache=_lldp_cache)


def collector_population(state, collector):
    """The NetBox-side device set a collector reconciles against."""
    if state is None:
        return []
    devs = state["devices"]
    if collector == "meraki":
        return [d for d in devs
                if (d.get("mfr") or "").lower() == "meraki"
                or (d.get("type") or "").startswith(("Meraki", "MS", "MR"))]
    if collector == "xiq":
        return [d for d in devs if d.get("role") == "access-point" and any(v in (d.get("mfr") or "").lower() for v in ("extreme", "aerohive"))]
    roles = COLLECTOR_ROLES.get(collector) or set()
    return [d for d in devs if d.get("role") in roles]


# ---------------------------------------------------------------------------
# run storage + changes (tracking)
# ---------------------------------------------------------------------------

def store_run(collector, payload):
    d = RUNS_DIR / collector
    d.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = d / (stamp + ".json")
    payload = dict(payload)
    payload["stored_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    path.write_text(json.dumps(payload, indent=1))
    return path


def load_runs(collector):
    d = RUNS_DIR / collector
    if not d.exists():
        return []
    out = []
    for p in sorted(d.glob("*.json")):
        try:
            out.append(json.loads(p.read_text()))
        except Exception:
            pass
    return out


def diff_named(old, new, key="name", fields=None):
    """Diff two device lists by key: returns (added, removed, changed)."""
    if fields is None:
        fields = ("ip", "mac", "macs", "site", "feed", "port", "ports")
    om = {x[key]: x for x in old if x.get(key)}
    nm = {x[key]: x for x in new if x.get(key)}
    added = [nm[k] for k in nm if k not in om]
    removed = [om[k] for k in om if k not in nm]
    changed = []
    for k in nm:
        if k in om:
            fd = {}
            for f in fields:
                if om[k].get(f) != nm[k].get(f):
                    fd[f] = (om[k].get(f), nm[k].get(f))
            if fd:
                changed.append({"key": k, "fields": fd})
    return added, removed, changed


# ---------------------------------------------------------------------------
# job runner (one at a time)
# ---------------------------------------------------------------------------

job_lock = threading.Lock()
jobs = {}
job_counter = [0]


def clean(line):
    return TS_RE.sub("", line.rstrip("\n"))


def run_one(job, collector, cmd):
    job["current"] = collector or job["action"]
    job["lines"].append("$ " + " ".join(cmd[1:]))
    proc = subprocess.Popen(cmd, cwd=str(SCRIPTS), stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True,
                            start_new_session=True)

    def killer():
        try:
            os.killpg(proc.pid, 9)
        except Exception:
            pass

    timer = threading.Timer(JOB_TIMEOUT, killer)
    timer.start()
    rc = None
    try:
        for raw in proc.stdout:
            line = clean(raw)
            job["lines"].append(line)
            if len(job["lines"]) > 5000:
                del job["lines"][:1000]
            m = SUMMARY_RE.search(line)
            if m and collector:
                job["summaries"][collector] = {
                    "seen": int(m.group(1)), "already": int(m.group(2)),
                    "new": int(m.group(3)), "skipped": int(m.group(4)),
                    "errors": int(m.group(5))}
            if "WOULD ADD " in line:
                job["items"].append(line.split("WOULD ADD ", 1)[1])
            elif "CREATED " in line:
                job["items"].append("ADDED: " + line.split("CREATED ", 1)[1])
            em = EXCEL_RE.search(line)
            if em:
                job["sheets"] = int(em.group(2))
                job["devices"] = int(em.group(3))
            vm = VERIFIED_RE.search(line)
            if vm:
                job["devices"] = int(vm.group(1))
                job["differences"] = int(vm.group(2))
                job["sheets"] = int(vm.group(3))
        rc = proc.wait()
    finally:
        timer.cancel()
    job["exit_codes"][collector or job["action"]] = rc
    return rc


def run_nmap(job):
    import xml.etree.ElementTree as ET
    target, profile = job["target"], job["profile"]
    cmd = ["nmap", "-oX", "-", "-T3", target]
    if profile == "ping":
        cmd += ["-sn"]
    elif profile == "svc":
        cmd += ["-sT", "--top-ports", "100", "-sV", "--version-intensity", "2",
                "--host-timeout", "60s"]
    else:
        cmd += ["-sT", "--top-ports", "100", "--host-timeout", "60s"]
    job["lines"].append("$ " + " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=JOB_TIMEOUT)
    hosts = []
    try:
        root = ET.fromstring(proc.stdout)
        for h in root.iter("host"):
            st = h.find("status")
            if st is None or st.get("state") != "up":
                continue
            ip = mac = vendor = ""
            for a in h.iter("address"):
                if a.get("addrtype") == "ipv4":
                    ip = a.get("addr")
                elif a.get("addrtype") == "mac":
                    mac = a.get("addr")
                    vendor = a.get("vendor") or ""
            hn = ""
            hnel = h.find("hostnames/hostname")
            if hnel is not None:
                hn = hnel.get("name") or ""
            ports = []
            for p in h.iter("port"):
                stel = p.find("state")
                if stel is not None and stel.get("state") == "open":
                    svc = p.find("service")
                    ports.append("%s/%s %s" % (
                        p.get("portid"), p.get("protocol"),
                        (svc.get("name") + " " + (svc.get("product") or "")).strip()
                        if svc is not None else ""))
            if ip:
                hosts.append({"ip": ip, "mac": mac, "vendor": vendor,
                              "hostname": hn, "ports": ports})
    except Exception as e:
        job["lines"].append("nmap output parse error: %s" % e)
    job["hosts"] = hosts
    job["exit_codes"]["nmap"] = proc.returncode
    job["lines"].append("nmap: %d hosts up on %s" % (len(hosts), target))
    store_run("nmap", {"user": job["user"], "target": target,
                       "profile": profile, "hosts": hosts})
    audit("nmap", user=job["user"], target=target, profile=profile,
          hosts=len(hosts))


def job_main(job):
    started = time.time()
    try:
        if job["action"] == "excel":
            stamp = datetime.now().strftime("%Y-%m-%d-%H%M%S")
            job["file"] = "netbox-register-%s.xlsx" % stamp
            out = DOWNLOADS / job["file"]
            rc = run_one(job, None, [str(SCRIPTS_PY), "erate_register.py",
                                     "--recorded", "--output", str(out)])
            if rc != 0:
                raise RuntimeError("Recorded register generation failed")
            sidecar = Path(str(out) + ".json")
            if sidecar.exists():
                job["overview"] = json.loads(sidecar.read_text())
                job["devices"] = job["overview"].get("devices")
                job["sheets"] = job["overview"].get("site_sheets")
        elif job["action"] == "excel_verified":
            stamp = datetime.now().strftime("%Y-%m-%d-%H%M%S")
            job["file"] = "netbox-register-verified-%s.xlsx" % stamp
            out = DOWNLOADS / job["file"]
            rc = run_one(job, None, [str(SCRIPTS_PY), "erate_register.py",
                                     "--output", str(out)])
            if rc != 0:
                raise RuntimeError("Verified register generation failed")
            sidecar = Path(str(out) + ".json")
            if sidecar.exists():
                job["overview"] = json.loads(sidecar.read_text())
        elif job["action"] == "nmap":
            run_nmap(job)
        elif job["action"] == "deepscan":
            run_deepscan(job)
        else:
            state = get_state()
            for c in job["collectors"]:
                before = len(job["items"])
                cmd = [str(SCRIPTS_PY), COLLECTORS[c]["script"]]
                if job["action"] == "apply":
                    cmd.append("--apply")
                run_one(job, c, cmd)
                if job["action"] == "scan":
                    known = [{"name": d["name"], "ip": d["ip"],
                              "macs": d["macs"], "site": d["site"]}
                             for d in collector_population(state, c)]
                    store_run(c, {"user": job["user"],
                                  "summary": job["summaries"].get(c),
                                  "items": job["items"][before:],
                                  "known": known})
    except Exception as e:  # never leave the lock held
        job["lines"].append("ERROR in web app runner: %s" % e)
        job["exit_codes"][job["action"]] = 1
        if job["action"] in ("excel", "excel_verified"):
            job["file"] = None
    job["duration_s"] = round(time.time() - started, 1)
    job["status"] = "done"
    job["finished_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = {"ts": job["started_at"], "user": job["user"],
             "action": job["action"], "collectors": job["collectors"],
             "summaries": job["summaries"], "exit_codes": job["exit_codes"],
             "duration_s": job["duration_s"]}
    if job["action"] in ("excel", "excel_verified"):
        entry["devices"] = job.get("devices")
        entry["sheets"] = job.get("sheets")
        entry["file"] = job.get("file")
        if job["action"] == "excel_verified":
            entry["differences"] = job.get("differences")
        if job.get("overview"):
            entry["overview"] = job["overview"]
    if job["action"] != "nmap":  # nmap audits itself (it knows its counts)
        append_history(entry)
    job_lock.release()


def start_job(user, action, collectors, **kw):
    if not job_lock.acquire(blocking=False):
        return None
    job_counter[0] += 1
    job = {"id": job_counter[0], "user": user, "action": action,
           "collectors": collectors, "status": "running", "current": "",
           "lines": [], "items": [], "summaries": {}, "exit_codes": {},
           "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
           "finished_at": "", "duration_s": None, "file": None,
           "devices": None, "sheets": None, "differences": None,
           "overview": None, "hosts": [], "target": kw.get("target", ""),
           "profile": kw.get("profile", "top")}
    job.update(kw)
    jobs[job["id"]] = job
    threading.Thread(target=job_main, args=(job,), daemon=True).start()
    return job


# ---------------------------------------------------------------------------
# device info pull (one attempt per device, standing credential for its class)
# ---------------------------------------------------------------------------

def _parse_cisco_version(raw, facts):
    m = re.search(r"^(\S+) uptime is (.+)$", raw, re.M)
    if m:
        facts["hostname"] = m.group(1)
        facts["uptime"] = m.group(2).strip()
    m = re.search(r"[Vv]ersion ([\d][\w().-]+)", raw)
    facts["version"] = m.group(1) if m else ""
    m = re.search(r"cisco (WS-\S+|C\d{4}\S*|MS\d+\S*)", raw)
    facts["model"] = m.group(1) if m else ""
    m = re.search(r"[Ss]ystem [Ss]erial [Nn]umber\D{0,4}([A-Z0-9]{8,})", raw)
    if not m:
        m = re.search(r"[Pp]rocessor board ID (\w+)", raw)
    facts["serial"] = m.group(1) if m else ""
    return facts


def _device_info_openssh_legacy(ip, user, pw):
    """One fallback attempt for legacy IOS SSH stacks that paramiko 5
    can no longer negotiate (group1/group14-sha1 KEX, CBC ciphers,
    ssh-rsa host keys). The legacy algorithms are enabled for this
    single connection only. The password travels via the child's
    SSHPASS environment - never argv, never a file, never a log."""
    env = dict(os.environ)
    env["SSHPASS"] = pw
    cmd = ["sshpass", "-e", "ssh",
           "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null",
           "-o", "ConnectTimeout=10",
           "-o", "KexAlgorithms=+diffie-hellman-group14-sha1,"
                 "diffie-hellman-group-exchange-sha1,"
                 "diffie-hellman-group1-sha1",
           "-o", "HostKeyAlgorithms=+ssh-rsa",
           "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
           "-o", "Ciphers=+aes128-cbc,aes256-cbc,aes192-cbc,3des-cbc",
           "%s@%s" % (user, ip), "show version"]
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=45, env=env)
    if proc.returncode != 0:
        tail = (proc.stderr or "").strip().splitlines()
        return {"ok": False,
                "error": "legacy OpenSSH attempt failed: %s"
                         % (tail[-1][:140] if tail else "rc=%d"
                            % proc.returncode)}
    facts = {"ok": True, "ip": ip, "raw": proc.stdout,
             "via": "openssh-legacy"}
    return _parse_cisco_version(proc.stdout, facts)


def device_info(ip, cls):
    """SSH login with the class credential from .env; pull identity facts.
    Exactly one connection attempt; no retries, no credential spraying."""
    import paramiko
    meta = DEVICE_CLASSES[cls]
    user = env_value(meta["user"])
    pw = env_value(meta["pw"])
    if not user or not pw:
        return {"ok": False, "error": "No credential configured for this "
                "class yet (Admin page)."}
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(ip, username=user, password=pw, timeout=10,
                       auth_timeout=10, banner_timeout=10,
                       allow_agent=False, look_for_keys=False)
    except Exception as e:
        err = "%s: %s" % (type(e).__name__, e)
        if meta["kind"] != "linux" and any(
                w in err for w in ("Incompatible", "no acceptable",
                                   "Unable to negotiate", "no matching")):
            return _device_info_openssh_legacy(ip, user, pw)
        return {"ok": False, "error": err}
    facts = {"ok": True, "ip": ip, "class": cls, "raw": "",
             "via": "paramiko"}
    try:
        if meta["kind"] == "linux":
            _in, out, _err = client.exec_command(
                "hostname; uname -srm; grep PRETTY_NAME /etc/os-release; "
                "uptime -p 2>/dev/null || uptime; "
                "dmidecode -s system-product-name 2>/dev/null; "
                "dmidecode -s system-serial-number 2>/dev/null", timeout=20)
            raw = out.read().decode(errors="replace")
            facts["raw"] = raw
            lines = [l.strip() for l in raw.splitlines() if l.strip()]
            facts["hostname"] = lines[0] if lines else ""
            facts["model"] = lines[4] if len(lines) > 4 else ""
            facts["serial"] = lines[5] if len(lines) > 5 else ""
            facts["version"] = lines[2] if len(lines) > 2 else ""
            facts["uptime"] = lines[3] if len(lines) > 3 else ""
        else:
            chan = client.invoke_shell(width=200)
            time.sleep(1.0)
            chan.send("terminal length 0\n")
            time.sleep(0.5)
            chan.send("show version\n")
            time.sleep(2.5)
            raw = ""
            while chan.recv_ready():
                raw += chan.recv(65536).decode(errors="replace")
                time.sleep(0.3)
            facts["raw"] = raw
            _parse_cisco_version(raw, facts)
    except Exception as e:
        facts["ok"] = False
        facts["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        client.close()
    return facts


# ---------------------------------------------------------------------------
# pages: layout
# ---------------------------------------------------------------------------

CSS = """
<style>
body{font-family:system-ui,Arial,sans-serif;margin:2em auto;max-width:1080px;
padding:0 1em;color:#1c2733;background:#f6f8fa}
h1{font-size:1.4em} h2{font-size:1.1em;margin-top:1.4em}
.card{background:#fff;border:1px solid #d5dce3;border-radius:8px;
padding:1em 1.2em;margin:0.8em 0}
.banner{border-radius:8px;padding:0.8em 1.2em;margin:0.8em 0}
.warn{background:#fff4d6;border:1px solid #e3c86b}
.ok{background:#e2f4e5;border:1px solid #8fce9b}
.bad{background:#fde8e8;border:1px solid #e39a9a}
button{background:#0b5cad;color:#fff;border:0;border-radius:6px;
padding:0.5em 1.1em;font-size:0.95em;cursor:pointer;margin-right:0.5em}
button:disabled{background:#9db8cc;cursor:not-allowed}
button.add{background:#1e7d32}
table{border-collapse:collapse;width:100%;background:#fff}
td,th{border:1px solid #d5dce3;padding:0.4em 0.6em;text-align:left;
font-size:0.92em;vertical-align:top}
pre{background:#10161d;color:#d7e3ee;padding:1em;border-radius:8px;
overflow:auto;max-height:55vh;font-size:0.82em;white-space:pre-wrap}
.flash{background:#fde8e8;border:1px solid #e39a9a;border-radius:8px;
padding:0.6em 1em;margin:0.6em 0}
.note{background:#e8f1fb;border:1px solid #9db8cc;border-radius:8px;
padding:0.6em 1em;margin:0.6em 0}
.small{color:#5a6b7a;font-size:0.88em}
a{color:#0b5cad}
input[type=text],input[type=password],input[type=email],select{
padding:0.45em;width:16em}
.topbar{display:flex;justify-content:space-between;align-items:flex-start}
.nav{font-size:0.9em;line-height:1.7}
.badge{display:inline-block;border-radius:4px;padding:0.05em 0.5em;
font-size:0.82em;border:1px solid #9db8cc;background:#eef3f7}
.badge.live{background:#e2f4e5;border-color:#8fce9b}
.badge.snap{background:#fff4d6;border-color:#e3c86b}
.badge.blocked{background:#fde8e8;border-color:#e39a9a}
/* Operator workspace */
body{max-width:1440px;margin:1.5rem auto;padding:0 clamp(12px,3vw,36px);background:#edf2f7}
.topbar{gap:16px;flex-wrap:wrap;background:#142c43;color:#fff;border-radius:16px;padding:18px;margin-bottom:18px}
.topbar a{color:#b9e6ff}.topbar .small{color:#e0ecf5}.topbar h1{margin:0 0 10px;font-size:1.55rem}
.nav{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.nav a{padding:4px 6px;border-radius:6px;text-decoration:none}.nav a:hover{background:#315069}
.card{border-radius:14px;padding:16px 20px;box-shadow:0 3px 15px #172f4810}
button,input,select{font:inherit}input,select{max-width:100%;border:1px solid #a9bacb;border-radius:8px}
button{min-height:40px} :where(a,button,input,select):focus-visible{outline:3px solid #0284c7;outline-offset:3px}
.inventory-metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:12px 0}
.inventory-metrics div{background:#f1f6fa;border:1px solid #d5e0ea;padding:15px;border-radius:12px}
.inventory-metrics strong{display:block;font-size:1.65rem;color:#164e73}
.table-wrap{overflow-x:auto}.inventory-filter{display:flex;align-items:end;gap:12px;flex-wrap:wrap}.inventory-filter label{display:grid;gap:5px}
@media(max-width:650px){body{margin:8px auto}.topbar{padding:12px}.card{padding:12px}button{margin-bottom:5px}.inventory-filter label{width:100%}.inventory-filter input,.inventory-filter select{width:100%}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{transition:none!important;animation:none!important}}
</style>
"""

HEAD = ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>NetBox Discovery</title>" + CSS + "</head><body>")
TAIL = "</body></html>"


def flashes_html():
    msgs = get_flashed_messages()
    if not msgs:
        return ""
    return "".join("<div class='flash'>%s</div>" % esc(m) for m in msgs)


def topbar():
    links = [("Home", "index"), ("Inventory", "inventory"), ("Coverage", "coverage"),
             ("Reconciliation", "reconciliation"), ("Conflicts", "conflicts"),
             ("LLDP map", "lldp_page"), ("nmap", "nmap_page"),
             ("Device info", "device_info_page"),
             ("Deep scan", "deep_scan_page"), ("Verify rooms", "verify"),
             ("Photos", "photos"), ("Changes", "changes"),
             ("Excel", "excel_page"), ("History", "history")]
    if is_admin():
        links.append(("Admin", "admin"))
    nav = " | ".join("<a href='%s'>%s</a>" % (url_for(ep), label)
                     for label, ep in links)
    return ("<div class='topbar'><div><h1>NetBox Discovery</h1>"
            "<div class='nav'>%s</div></div>"
            "<div class='small'>Signed in as <b>%s</b><br>"
            "<a href='%s'>Change password</a> | <a href='%s'>Log out</a>"
            "</div></div>" % (nav, esc(session.get("user", "")),
                              url_for("change_password"),
                              url_for("logout"))) + flashes_html()


def esc(s):
    return (str(s if s is not None else "").replace("&", "&amp;")
            .replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;")
            .replace("{", "&#123;").replace("}", "&#125;"))


# ---------------------------------------------------------------------------
# pages: auth
# ---------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        users = load_users()
        name = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        rec = users.get(name)
        ip = request.remote_addr or ""
        ok = False
        if rec and not rec.get("disabled"):
            if rec.get("locked_until", 0) > time.time():
                audit("login_locked", user=name, ip=ip)
            elif check_password_hash(rec["hash"], pw):
                ok = True
            else:
                rec["fails"] = int(rec.get("fails", 0)) + 1
                if rec["fails"] >= LOCK_AFTER:
                    rec["locked_until"] = time.time() + LOCK_MINUTES * 60
                    rec["fails"] = 0
                    audit("lockout", user=name, ip=ip,
                          minutes=LOCK_MINUTES)
                save_users(users)
                audit("login_fail", user=name, ip=ip)
        else:
            audit("login_fail", user=name, ip=ip)
        if ok:
            rec["fails"] = 0
            rec["locked_until"] = 0
            rec["last_login"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            rec["last_ip"] = ip
            save_users(users)
            session.clear()
            session["user"] = name
            session["sv"] = rec["sv"]
            session["seen"] = time.time()
            session.permanent = True
            audit("login_ok", user=name, ip=ip)
            if rec.get("must_change"):
                return redirect(url_for("change_password"))
            return redirect(url_for("index"))
        flash("Invalid username or password.")
    body = (HEAD + "<h1>NetBox Discovery</h1>" + flashes_html() +
            "<div class='card'><form method='post'>"
            "<p>Username<br><input type='text' name='username' required></p>"
            "<p>Password<br><input type='password' name='password' required></p>"
            "<button type='submit'>Log in</button></form>"
            "<p class='small'><a href='%s'>Forgot password</a> | "
            "<a href='%s'>Forgot username</a></p></div>"
            % (url_for("forgot"), url_for("forgot_username")) + TAIL)
    return render_template_string(body)


@app.route("/logout")
def logout():
    name = session.get("user")
    if name:
        users = load_users()
        if name in users:
            users[name]["sv"] = int(users[name].get("sv", 1)) + 1
            save_users(users)
        audit("logout", user=name)
    session.clear()
    return redirect(url_for("login"))


@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    sent = False
    if request.method == "POST":
        ident = request.form.get("ident", "").strip()
        users = load_users()
        target = None
        for name, rec in users.items():
            if name == ident or (rec.get("email") and
                                 rec["email"].lower() == ident.lower()):
                target = (name, rec)
                break
        if target and target[1].get("email") and not target[1].get("disabled"):
            name, rec = target
            token = secrets.token_urlsafe(32)
            rec["reset"] = {
                "h": hashlib.sha256(token.encode()).hexdigest(),
                "exp": time.time() + 1800}
            users[name] = rec
            save_users(users)
            link = request.host_url.rstrip("/") + url_for("reset", token=token)
            msg = EmailMessage()
            msg["From"] = env_value("MAIL_FROM") or MAIL_FROM
            msg["To"] = rec["email"]
            msg["Subject"] = "NetBox Discovery - password reset"
            msg.set_content(
                "A password reset was requested for the NetBox Discovery "
                "account '%s'.\n\nReset link (valid 30 minutes, one use):\n"
                "%s\n\nIf you did not request this, ignore this email.\n"
                % (name, link))
            try:
                with smtplib.SMTP(env_value("SMTP_RELAY") or SMTP_RELAY, 25,
                          timeout=15) as s:
                    s.send_message(msg)
                audit("password_reset_requested", user=name, emailed=True)
            except Exception as e:
                audit("password_reset_requested", user=name, emailed=False,
                      error=str(e)[:120])
        else:
            audit("password_reset_requested", user=ident, emailed=False)
        sent = True
    body = (HEAD + "<h1>Forgot password</h1>" + flashes_html() +
            ("<div class='note'>If an account with an email on file "
             "matches, a reset link has been sent. The link is valid for "
             "30 minutes and works once. If your account has no email on "
             "file, an admin can reset it for you.</div>"
             if sent else "") +
            "<div class='card'><form method='post'>"
            "<p>Username or email<br><input type='text' name='ident' required></p>"
            "<button type='submit'>Send reset link</button></form>"
            "<p class='small'><a href='%s'>Back to log in</a></p></div>"
            % url_for("login") + TAIL)
    return render_template_string(body)


@app.route("/forgot-username")
def forgot_username():
    body = (HEAD + "<h1>Forgot username</h1>"
            "<div class='card'><p>Usernames are issued by the app admins. "
            "Ask an admin - they can see the account list on the "
            "Admin page and confirm your username.</p>"
            "<p class='small'><a href='%s'>Back to log in</a></p></div>"
            % url_for("login") + TAIL)
    return render_template_string(body)


@app.route("/reset/<token>", methods=["GET", "POST"])
def reset(token):
    th = hashlib.sha256(token.encode()).hexdigest()
    users = load_users()
    name = None
    for n, rec in users.items():
        r = rec.get("reset")
        if r and r.get("h") == th and r.get("exp", 0) > time.time():
            name = n
            break
    if name is None:
        return (HEAD + "<h1>Reset link</h1><div class='flash'>This reset "
                "link is invalid or has expired. Request a new one.</div>"
                "<p><a href='%s'>Back to log in</a></p>"
                % url_for("login") + TAIL)
    if request.method == "POST":
        new = request.form.get("new", "")
        if len(new) < MIN_PASSWORD:
            flash("Password must be at least %d characters." % MIN_PASSWORD)
        else:
            rec = users[name]
            rec["hash"] = generate_password_hash(new)
            rec["reset"] = None
            rec["must_change"] = False
            rec["fails"] = 0
            rec["locked_until"] = 0
            rec["sv"] = int(rec.get("sv", 1)) + 1
            save_users(users)
            audit("password_reset_completed", user=name)
            flash("Password set. Log in with the new password.")
            return redirect(url_for("login"))
    body = (HEAD + "<h1>Set a new password</h1>" + flashes_html() +
            "<div class='card'><form method='post'>"
            "<p>New password (min %d characters)<br>"
            "<input type='password' name='new' required></p>"
            "<button type='submit'>Set password</button></form></div>"
            % MIN_PASSWORD + TAIL)
    return render_template_string(body)


@app.route("/change_password", methods=["GET", "POST"])
@login_required
def change_password():
    msg = ""
    users = load_users()
    name = session["user"]
    forced = bool(users.get(name, {}).get("must_change"))
    if request.method == "POST":
        cur = request.form.get("current", "")
        new = request.form.get("new", "")
        if not check_password_hash(users[name]["hash"], cur):
            msg = "Current password is wrong."
        elif len(new) < MIN_PASSWORD:
            msg = "New password must be at least %d characters." % MIN_PASSWORD
        else:
            users[name]["hash"] = generate_password_hash(new)
            users[name]["must_change"] = False
            users[name]["sv"] = int(users[name].get("sv", 1)) + 1
            save_users(users)
            session["sv"] = users[name]["sv"]
            audit("password_changed", user=name)
            msg = "Password changed."
            forced = False
    body = (HEAD + topbar() +
            ("<div class='flash'>%s</div>" % msg if msg else "") +
            ("<div class='note'>You are using a temporary password. Set "
             "your own password to continue.</div>" if forced else "") +
            "<div class='card'><h2>Change password</h2><form method='post'>"
            "<p>Current password<br><input type='password' name='current' required></p>"
            "<p>New password (min %d)<br><input type='password' name='new' required></p>"
            "<button type='submit'>Change</button></form></div>"
            % MIN_PASSWORD + TAIL)
    return render_template_string(body)


# ---------------------------------------------------------------------------
# pages: home / excel / reconciliation / conflicts / coverage
# ---------------------------------------------------------------------------

def snapshot_warning(data):
    if not data:
        return ""
    issues = ["%s: %s%s" % (name, info["status"], (" (%s hours)" % info["age_hours"]) if info["age_hours"] is not None else "") for name, info in data.get("snapshot_health", {}).items() if info["status"] != "fresh"]
    return "<div class='banner warn'><b>Snapshot evidence warning:</b> %s. Refresh exports before applying changes. File age is not device poll age.</div>" % esc("; ".join(issues)) if issues else ""


def source_badges(collector, state):
    """Per-collector freshness: what feeds it + NetBox data liveness."""
    badges = []
    if state and state.get("mode") == "api":
        badges.append("<span class='badge live'>NetBox: LIVE</span>")
    else:
        t = ""
        if state:
            t = state["snapshot_times"].get("nb_devices.jsonl", "")
        badges.append("<span class='badge snap'>NetBox: SNAPSHOT %s</span>"
                      % esc(t))
    if collector == "meraki":
        if meraki_configured():
            badges.append("<span class='badge live'>Meraki API: LIVE</span>")
        else:
            badges.append("<span class='badge blocked'>Meraki API: key not "
                          "configured</span>")
    elif collector == "xiq":
        badges.append("<span class='badge'>XIQ: %s</span>" % ("configured; scan to verify" if env_value("XIQ_API_TOKEN") else "token not configured"))
    else:
        badges.append("<span class='badge'>LibreNMS: see Coverage for evidence age</span>")
        if collector == "phones":
            badges.append("<span class='badge live'>CUCM TFTP: checked live "
                          "at scan time</span>")
    return " ".join(badges)


@app.route("/")
@login_required
def index():
    tok = token_configured()
    state = get_state()
    parts = [HEAD, topbar()]
    parts.append(snapshot_warning(state))
    parts.append("<p class='small'>Review <a href='%s'>Coverage</a> for LibreNMS export age before applying collector changes.</p>" % url_for("coverage"))
    parts.append("<div class='card'><h2>Start here</h2><p>Find recorded devices, review evidence coverage and resolve conflicts before writing to NetBox.</p><p><a href='%s'>Inventory explorer</a> · <a href='%s'>Coverage</a> · <a href='%s'>Conflicts</a></p></div>" % (url_for("inventory"), url_for("coverage"), url_for("conflicts")))
    if tok:
        parts.append("<div class='banner ok'><b>Live mode.</b> A NetBox API "
                     "token is configured, so scans read live data and the "
                     "Add buttons can write to NetBox.</div>")
    else:
        parts.append("<div class='banner warn'><b>Snapshot mode.</b> No "
                     "NetBox API token is configured yet, so scans run "
                     "against the saved snapshot data and <b>Add missing is "
                     "disabled</b>. An admin can paste the token on the "
                     "Admin page - no file editing needed.</div>")
    parts.append("<div class='card'><h2>Run everything</h2>"
                 "<form method='post' action='%s' style='display:inline'>"
                 "<button type='submit'>Scan all</button></form>"
                 "<span class='small'>Dry-run of configured collectors, one "
                 "after another. Writes nothing.</span></div>"
                 % url_for("scan_all"))
    for key, meta in COLLECTORS.items():
        last = last_scan(key)
        last_html = "<span class='small'>No scan recorded yet.</span>"
        if last:
            s = last["summaries"][key]
            last_html = ("<span class='small'>Last scan %s by %s: seen %d, "
                         "already in NetBox %d, <b>new %d</b>, skipped %d, "
                         "errors %d.</span>" % (last["ts"], last["user"],
                                                s["seen"], s["already"],
                                                s["new"], s["skipped"],
                                                s["errors"]))
        note = ""
        if key == "xiq" and not env_value("XIQ_API_TOKEN"):
            note = "<p class='small'>Configure a read-only XIQ token in Admin before scanning.</p>"
        if key == "meraki" and not meraki_configured():
            note = ("<p class='small'>Note: no Meraki API key is configured "
                    "yet, so this scan will report that and stop - the "
                    "other collectors do not need it.</p>")
        if tok:
            add_btn = ("<form method='post' action='%s' style='display:inline'>"
                       "<button class='add' type='submit'>Add missing to "
                       "NetBox</button></form>" % url_for("apply", collector=key))
        else:
            add_btn = ("<button class='add' disabled>Add missing to "
                       "NetBox</button> <span class='small'>NetBox token "
                       "not configured yet.</span>")
        parts.append(
            "<div class='card'><h2>%s</h2><p>%s</p>%s"
            "<form method='post' action='%s' style='display:inline'>"
            "<button type='submit'>Scan</button></form>%s"
            "<p class='small'>Scan is a dry-run: it only shows what would "
            "be added. Add writes only devices that are not already in "
            "NetBox (merge-only - nothing is moved or deleted).</p>"
            "<p>%s</p></div>"
            % (meta["title"], source_badges(key, state), note,
               url_for("scan", collector=key), add_btn, last_html))
    le = last_excel()
    excel_line = "No register generated yet."
    if le:
        excel_line = ("Last generated %s by %s (%s): %s devices, %s site "
                      "sheets." % (le["ts"], le["user"],
                                   "Verified - live check"
                                   if le["action"] == "excel_verified"
                                   else "From NetBox",
                                   le.get("devices"), le.get("sheets")))
    parts.append(
        "<div class='card'><h2>Excel register</h2>"
        "<p><a href='%s'><button type='button'>Open the Excel page</button>"
        "</a></p><p class='small'>%s Two modes: <b>From NetBox</b> (what is "
        "recorded) and <b>Verified - live check</b> (a fresh live pass with "
        "a Differences sheet). Both include the MDF-IDF Overview sheet.</p>"
        "</div>" % (url_for("excel_page"), esc(excel_line)))
    parts.append("<p class='small'>Scripts live in "
                 "the folder above this web app and keep their own logs "
                 "in its logs folder. Site is always proven, never guessed; "
                 "a cable is only recorded when the feeding port is "
                 "proven.</p>")
    parts.append(TAIL)
    return render_template_string("".join(parts))


def _start_or_flash(action, collectors, **kw):
    job = start_job(session["user"], action, collectors, **kw)
    if job is None:
        flash("A run is already in progress - wait for it to finish first.")
        return redirect(url_for("index"))
    return redirect(url_for("job_page", job_id=job["id"]))


@app.route("/scan/<collector>", methods=["POST"])
@login_required
def scan(collector):
    if collector not in COLLECTORS:
        return redirect(url_for("index"))
    return _start_or_flash("scan", [collector])


@app.route("/scan_all", methods=["POST"])
@login_required
def scan_all():
    return _start_or_flash("scan", [key for key in COLLECTORS if (key != "xiq" or env_value("XIQ_API_TOKEN")) and (key != "meraki" or meraki_configured())])


@app.route("/apply/<collector>", methods=["POST"])
@login_required
def apply(collector):
    if collector not in COLLECTORS:
        return redirect(url_for("index"))
    if not token_configured():
        flash("NetBox token not configured yet - adding is disabled. "
              "Scans and the Excel register still work.")
        return redirect(url_for("index"))
    return _start_or_flash("apply", [collector])


@app.route("/excel", methods=["GET"])
@login_required
def excel_page():
    le = last_excel()
    info = "<p class='small'>No register has been generated yet.</p>"
    if le:
        info = ("<p class='small'>Last generated: <b>%s</b> by %s - mode: "
                "<b>%s</b>, %s devices, %s site sheets, file %s.</p>"
                % (esc(le["ts"]), esc(le["user"]),
                   "Verified - live check" if le["action"] == "excel_verified"
                   else "From NetBox", le.get("devices"), le.get("sheets"),
                   esc(le.get("file") or "")))
    body = (HEAD + topbar() + "<h2>Excel register</h2>" + info +
            "<div class='card'><h2>Mode 1 - From NetBox</h2>"
            "<form method='post' action='%s'>"
            "<button type='submit'>Generate - From NetBox</button></form>"
            "<p class='small'>Built purely from NetBox as it stands right "
            "now: Summary, closet-grouped school sheets, APs, endpoints and the MDF-IDF Overview. "
            "Fast. Shows what is RECORDED, not live verified. Passive items and test sites are separated; closet pages contain closet gear only.</p></div>"
            "<div class='card'><h2>Mode 2 - Verified (live check)</h2>"
            "<form method='post' action='%s'>"
            "<button type='submit'>Generate - Verified live check</button>"
            "</form>"
            "<p class='small'>The E-Rate register uses fresh identity-matched LibreNMS poll evidence, XIQ AP connection status and optional curated observations. Unknowns, not-answering and removed records stay separate. Includes closet power and UPS planning; no network scans or writes. Coverage depends on configured sources.</p></div>" % (url_for("excel"), url_for("excel_verified"))
            + TAIL)
    return render_template_string(body)


@app.route("/excel", methods=["POST"])
@login_required
def excel():
    return _start_or_flash("excel", [])


@app.route("/excel_verified", methods=["POST"])
@login_required
def excel_verified():
    return _start_or_flash("excel_verified", [])


@app.route("/job/<int:job_id>")
@login_required
def job_page(job_id):
    job = jobs.get(job_id)
    if job is None:
        flash("That run is no longer in memory - see History.")
        return redirect(url_for("history"))
    refresh = "<meta http-equiv='refresh' content='5'>" \
        if job["status"] == "running" else ""
    title = {"scan": "Scan", "apply": "Add missing", "excel": "Excel - From NetBox",
             "excel_verified": "Excel - Verified live check", "nmap": "nmap sweep"}
    parts = ["<!doctype html><html><head><meta charset='utf-8'><title>Run "
             "result</title>", CSS, refresh, "</head><body>", topbar()]
    label = title.get(job["action"], job["action"])
    if job["collectors"]:
        label += " - " + ", ".join(COLLECTORS[c]["title"]
                                   for c in job["collectors"])
    if job["action"] == "nmap":
        label += " - %s (%s)" % (job["target"], job["profile"])
    parts.append("<h2>%s</h2>" % label)
    parts.append("<p class='small'>Started %s by %s | Status: <b>%s</b>"
                 % (job["started_at"], job["user"], job["status"]))
    if job["status"] == "done":
        parts.append(" | Finished %s (%s s) | Exit codes: %s"
                     % (job["finished_at"], job["duration_s"],
                        job["exit_codes"]))
    parts.append("</p>")
    for c, s in job["summaries"].items():
        parts.append("<div class='banner ok'>%s: seen %d | already in "
                     "NetBox %d | <b>new %d</b> | skipped %d | errors %d"
                     "</div>" % (COLLECTORS[c]["title"], s["seen"],
                                 s["already"], s["new"], s["skipped"],
                                 s["errors"]))
    if job["action"] in ("excel", "excel_verified") \
            and job["status"] == "done" and job.get("file") and job.get("devices") is not None:
        extra = ""
        if job["action"] == "excel_verified":
            extra = " Quarantine / review records: %s." % job.get("differences")
        parts.append("<div class='banner ok'>Workbook ready: %d devices, "
                     "%d site sheets.%s <a href='%s'><b>Download the Excel "
                     "file</b></a></div>"
                     % (job["devices"], job["sheets"], extra,
                        url_for("download", job_id=job["id"])))
    if job["action"] == "nmap" and job["status"] == "done":
        rows = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (esc(h["ip"]), esc(h["mac"]), esc(h["vendor"]),
               esc(h["hostname"]), esc("; ".join(h["ports"])))
            for h in job["hosts"])
        parts.append("<h2>Hosts up (%d)</h2><table><tr><th>IP</th><th>MAC</th>"
                     "<th>Vendor</th><th>Hostname</th><th>Open ports</th>"
                     "</tr>%s</table>" % (len(job["hosts"]), rows))
    if job["items"]:
        rows = "".join("<tr><td>%s</td></tr>" % esc(i) for i in job["items"])
        parts.append("<h2>Devices (%d)</h2><table>%s</table>"
                     % (len(job["items"]), rows))
    parts.append("<h2>Output</h2><pre>%s</pre>"
                 % esc("\n".join(job["lines"][-800:])))
    parts.append(TAIL)
    return render_template_string("".join(parts))


@app.route("/download/<int:job_id>")
@login_required
def download(job_id):
    job = jobs.get(job_id)
    if not job or job["action"] not in ("excel", "excel_verified") \
            or not job.get("file"):
        flash("No workbook for that run - generate it again.")
        return redirect(url_for("excel_page"))
    path = DOWNLOADS / job["file"]
    if not path.exists():
        flash("The workbook file is gone - generate it again.")
        return redirect(url_for("excel_page"))
    return send_file(str(path), as_attachment=True,
                     download_name=job["file"])


def latest_workbook_info():
    # Reconciliation is NetBox vs the Mode 1 (From NetBox) register -
    # never vs a Verified workbook (which lists live devices only).
    files = [p for p in DOWNLOADS.glob("netbox-register-*.xlsx")
             if not p.name.startswith("netbox-register-verified-")]
    files = sorted(files, key=lambda p: p.stat().st_mtime)
    if not files:
        return None
    return run_nbdata("excelinfo", str(files[-1]))


@app.route("/inventory")
@login_required
def inventory():
    """Search the existing read model, not the network. No mutations."""
    state = get_state()
    if not state:
        return HEAD + topbar() + "<div class='banner bad'>Inventory source unavailable. Check Coverage and credentials.</div>" + TAIL
    query = request.args.get("q", "")[:200].strip().casefold()
    site = request.args.get("site", "")[:150]
    role = request.args.get("role", "")[:150]
    rows = state.get("devices", [])
    def matches(d):
        values = [d.get(k, "") for k in ("name", "site", "role", "type", "serial", "ip", "status")]
        values.extend(d.get("macs") or [])
        conn = d.get("conn") or {}
        values.extend([conn.get("peer", ""), conn.get("peer_port", "")])
        return (not site or d.get("site") == site) and (not role or d.get("role") == role) and (
            not query or query in " ".join(str(v or "") for v in values).casefold())
    filtered = sorted((d for d in rows if matches(d)), key=lambda d: (
        d.get("site") or "", d.get("name") or "", str(d.get("id") or "")))
    page_size = 100
    page = request.args.get("page", 1, type=int) or 1
    pages = max(1, (len(filtered) + page_size - 1) // page_size)
    page = max(1, min(page, pages))
    shown = filtered[(page - 1) * page_size:page * page_size]
    def options(key, selected):
        vals = sorted({d.get(key) for d in rows if d.get(key)})
        return "<option value=''>All</option>" + "".join(
            "<option value='%s'%s>%s</option>" % (esc(v), " selected" if v == selected else "", esc(v)) for v in vals)
    parts = [HEAD, topbar(), "<div class='card'><h2>Inventory explorer</h2>",
             "<p>Search names, IPs, MACs, serials, models and feeding switch ports. Read-only view of the recorded inventory.</p>",
             "<p class='small'>Source: %s · generated %s. This is not proof of live reachability.</p>" % (esc(state.get("mode")), esc(state.get("generated_at"))),
             "<div class='inventory-metrics'><div><strong>%d</strong>Recorded devices</div><div><strong>%d</strong>Matching devices</div><div><strong>%d</strong>Matching sites</div></div>" % (
                 len(rows), len(filtered), len({d.get("site") for d in filtered if d.get("site")})),
             "<form class='inventory-filter' method='get'><label>Search<input type='text' name='q' maxlength='200' value='%s'></label>" % esc(request.args.get("q", "")[:200]),
             "<label>Site<select name='site'>%s</select></label><label>Role<select name='role'>%s</select></label>" % (options("site", site), options("role", role)),
             "<button>Search</button><a href='%s'>Clear filters</a></form>" % url_for("inventory"),
             "<p>Page %d of %d</p><div class='table-wrap'><table><thead><tr><th>Name</th><th>Site</th><th>Role / model</th><th>IP / MAC</th><th>Serial</th><th>Recorded connection</th></tr></thead><tbody>" % (page, pages)]
    for d in shown:
        conn = d.get("conn") or {}
        values = [d.get("name"), d.get("site"), " / ".join(filter(None, [d.get("role"), d.get("type")])),
                  " / ".join(filter(None, [d.get("ip"), ", ".join(d.get("macs") or [])])),
                  d.get("serial"), " / ".join(filter(None, [conn.get("peer"), conn.get("peer_port")]))]
        parts.append("<tr>" + "".join("<td>%s</td>" % esc(v or "—") for v in values) + "</tr>")
    if not shown:
        parts.append("<tr><td colspan='6'>No matching devices. Try clearing filters.</td></tr>")
    parts.append("</tbody></table></div><p>")
    for label, number in (("Previous", page - 1), ("Next", page + 1)):
        if 1 <= number <= pages:
            parts.append("<a href='%s'>%s</a> &nbsp;" % (esc(url_for("inventory", q=query, site=site, role=role, page=number)), label))
    parts.extend(["</p></div>", TAIL])
    return "".join(parts)


@app.route("/reconciliation")
@login_required
def reconciliation():
    state = get_state()
    info = latest_workbook_info()
    parts = [HEAD, topbar(), "<h2>Reconciliation</h2>"]
    if state is None:
        parts.append("<div class='flash'>NetBox data could not be loaded."
                     "</div>" + TAIL)
        return render_template_string("".join(parts))
    nb_names = {d["name"] for d in state["devices"]}
    xl_names = set(info["names"]) if info else set()
    parts.append("<div class='card'><h2>Totals</h2><table>"
                 "<tr><th></th><th>Devices</th></tr>"
                 "<tr><td>NetBox (%s)</td><td>%d</td></tr>"
                 % (esc(state["mode"]), state["total"]))
    if info:
        parts.append("<tr><td>Latest Excel (%s)</td><td>%d rows "
                     "(Summary says %s)</td></tr>"
                     % (esc(Path(info["file"]).name), info["device_rows"],
                        info["summary_total"]))
    parts.append("</table>")
    if info and info.get("population"):
        parts.append("<p class='small'>Curated register counts are intentionally different from raw NetBox totals. Population breakdown: %s.</p>" % esc("; ".join("%s: %s" % (k, v) for k, v in info["population"].items())))
    elif info:
        only_nb = sorted(nb_names - xl_names)
        only_xl = sorted(xl_names - nb_names)
        if not only_nb and not only_xl and \
                info["device_rows"] == state["total"]:
            parts.append("<p><span class='badge live'>RECONCILED</span> "
                         "NetBox and the Excel register agree exactly.</p>")
        else:
            parts.append("<p><span class='badge blocked'>DIFFERENCES</span> "
                         "%d in NetBox but not in Excel; %d in Excel but "
                         "not in NetBox.</p>" % (len(only_nb), len(only_xl)))
            for label, names in (("In NetBox, missing from Excel", only_nb),
                                 ("In Excel, missing from NetBox", only_xl)):
                if names:
                    parts.append("<h3>%s (%d)</h3><p class='small'>%s</p>"
                                 % (label, len(names),
                                    esc(", ".join(names[:200]))))
    parts.append("</div>")
    ds_runs = load_runs("deepscan")
    if ds_runs:
        r0 = ds_runs[-1]
        parts.append("<div class='card'><h2>Deep scan (find - login - "
                     "info)</h2><p class='small'>Latest run %s, scope "
                     "%s %s, by %s: found %d devices, login attempted on "
                     "%d, logged in to %d. Those merged records feed the "
                     "Changes diff. The register uses current identity-matched evidence, not saved deep scan claims.</p></div>"
                     % (esc(r0["stored_at"]), esc(r0["scope_type"]),
                        esc(r0["scope_value"]), esc(r0.get("user", "")),
                        r0["found"], r0["attempted"], r0["logged_in"]))
    parts.append("<div class='card'><h2>Per collector</h2><table>"
                 "<tr><th>Collector</th><th>Last scan: seen</th>"
                 "<th>already</th><th>new</th><th>In NetBox (class)</th>"
                 "<th>In Excel (class)</th></tr>")
    role_of = {"cameras": "security", "phones": "voice",
               "speakers": "intercom-paging"}
    for key, meta in COLLECTORS.items():
        last = last_scan(key)
        if last:
            s = last["summaries"][key]
            seen, alr, new = s["seen"], s["already"], s["new"]
        else:
            seen = alr = new = "-"
        pop = collector_population(state, key)
        xl_count = "-"
        if info:
            if key in ("meraki", "xiq"):
                xl_count = sum(1 for n in xl_names
                               if n in {d["name"] for d in pop})
            elif info.get("population"):
                xl_count = "Separate endpoint sheet"
            else:
                xl_count = info["per_role"].get(role_of[key], 0)
        parts.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                     "<td>%d</td><td>%s</td></tr>"
                     % (esc(meta["title"]), seen, alr, new, len(pop),
                        xl_count))
    parts.append("</table><p class='small'>Field verifications write "
                 "directly into NetBox (Admin token required) - there is "
                 "no app-side copy to reconcile. Anything verified in the "
                 "field appears here only once it is in NetBox.</p></div>")
    parts.append(TAIL)
    return render_template_string("".join(parts))


@app.route("/conflicts")
@login_required
def conflicts():
    state = get_state()
    parts = [HEAD, topbar(), "<h2>Conflicts - reported, never auto-fixed</h2>"]
    if state is None:
        parts.append("<div class='flash'>NetBox data could not be loaded."
                     "</div>" + TAIL)
        return render_template_string("".join(parts))
    cf = state["conflicts"]
    noc = cf["noc_school_addresses"]
    parts.append("<div class='card'><h2>Devices filed under the HQ site "
                 "with other sites' addresses (%d)</h2>"
                 "<p class='small'>Each device below is filed under the "
                 "headquarters site, but its IP address belongs to a "
                 "different site per the learned addressing plan. The app "
                 "reports them; it never moves a device.</p>"
                 % len(noc))
    rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (esc(x["name"]), esc(x["ip"]), esc(x["filed_site"]),
           esc(x["address_site"]), esc(x["role"]))
        for x in noc)
    parts.append("<table><tr><th>Device</th><th>IP</th><th>Filed under</th>"
                 "<th>Address belongs to</th><th>Role</th></tr>%s</table>"
                 "</div>" % rows)
    for title, rows_html in (
            ("Same MAC on two devices (%d)" % len(cf["duplicate_macs"]),
             "".join("<tr><td>%s</td><td>%s</td></tr>"
                     % (esc(x["mac"]), esc(", ".join(x["devices"])))
                     for x in cf["duplicate_macs"])),
            ("Same IP on two devices (%d)" % len(cf["duplicate_ips"]),
             "".join("<tr><td>%s</td><td>%s</td></tr>"
                     % (esc(x["ip"]), esc(", ".join(x["devices"])))
                     for x in cf["duplicate_ips"])),
            ("Duplicate device names (%d)" % len(cf["duplicate_names"]),
             "".join("<tr><td>%s</td><td>%d</td></tr>"
                     % (esc(x["name"]), x["count"])
                     for x in cf["duplicate_names"]))):
        parts.append("<div class='card'><h2>%s</h2><table>%s</table></div>"
                     % (title, rows_html or "<tr><td>none</td></tr>"))
    parts.append(TAIL)
    return render_template_string("".join(parts))


@app.route("/coverage")
@login_required
def coverage():
    state = get_state()
    ld = get_lldp()
    parts = [HEAD, topbar(), "<h2>Coverage - is the pipeline complete?</h2>"]
    if state is None or ld is None:
        parts.append("<div class='flash'>Data could not be loaded.</div>"
                     + TAIL)
        return render_template_string("".join(parts))
    lt = ld["snapshot_times"]
    parts.extend([snapshot_warning(state), snapshot_warning(ld)])
    rows = []

    def row(name, status, badge, fresh, count, note):
        rows.append("<tr><td>%s</td><td><span class='badge %s'>%s</span></td>"
                    "<td>%s</td><td>%s</td><td>%s</td></tr>"
                    % (name, badge, status, esc(fresh), esc(count),
                       esc(note)))

    row("Meraki API (switches & APs)",
        "FEEDING" if meraki_configured() else "BLOCKED",
        "live" if meraki_configured() else "blocked",
        "live" if meraki_configured() else "-",
        ("%d Meraki devices in NetBox" %
         len(collector_population(state, "meraki"))),
        "Live once the API key is set (Admin page)."
        if not meraki_configured() else "Live Dashboard data.")
    xiq_last = last_scan("xiq")
    xiq_ready = bool(env_value("XIQ_API_TOKEN"))
    row("ExtremeCloud IQ API (APs)", "CONFIGURED" if xiq_ready else "BLOCKED",
        "snap" if xiq_ready else "blocked", xiq_last.get("ts", "") if xiq_last else "not scanned",
        "%d Extreme/Aerohive APs in NetBox" % len(collector_population(state, "xiq")),
        "Run the XIQ collector to verify token and enumerate APs. Configured is not proof of connectivity.")
    row("LibreNMS - FDB / ARP / LLDP-CDP", "SNAPSHOT" if ld["mode"] == "snapshot" else "API", "snap",
        "snapshot " + lt.get("lnms_fdb.json", "") if ld["mode"] == "snapshot" else "API response; poll age unknown",
        "%d devices, %d FDB rows, %d ARP rows, %d links"
        % (ld["counts"]["devices"], ld["counts"]["fdb"],
           ld["counts"]["arp"], ld["counts"]["links"]),
        "Switch evidence: MAC tables, ARP, neighbor links.")
    row("Live Cisco core switches (direct read)", "BLOCKED", "blocked",
        "-", "-",
        "SSH from the app host is refused, so the app rides LibreNMS's polled "
        "copies of the same tables (poll time above). If direct login ever "
        "works, the Device info page will show it.")
    row("CUCM TFTP / CDP (phones)", "FEEDING", "live", "live at scan time",
        "%d voice devices in NetBox" % state["role_counts"].get("voice", 0),
        "CDP neighbors via LibreNMS + live TFTP config checks.")
    row("Camera enumeration", "FEEDING", "snap",
        "snapshot " + lt.get("lnms_fdb.json", ""),
        "%d security devices in NetBox"
        % state["role_counts"].get("security", 0),
        "FDB + ARP on the camera VLANs, Aiphone/Verkada exclusions applied.")
    row("Speaker enumeration (Axis)", "FEEDING", "snap",
        "snapshot " + lt.get("lnms_fdb.json", ""),
        "%d paging devices in NetBox"
        % state["role_counts"].get("intercom-paging", 0),
        "Axis audio OUIs + LLDP model names.")
    row("nmap sweeps", "FEEDING", "live", "live at run time",
        "%d run(s) stored" % len(load_runs("nmap")),
        "Gentle profiles only (-T3, defined port lists, no OS blasting).")
    row("NetBox (placement reference)",
        "LIVE" if state["mode"] == "api" else "SNAPSHOT",
        "live" if state["mode"] == "api" else "snap",
        "live API" if state["mode"] == "api"
        else "snapshot " + state["snapshot_times"].get("nb_devices.jsonl", ""),
        "%d devices, %d sites" % (state["total"], len(state["sites"])),
        "Rack-first placement reference for every collector.")
    parts.append("<table><tr><th>Source</th><th>Status</th><th>Freshness</th>"
                 "<th>Contribution</th><th>Notes</th></tr>%s</table>"
                 % "".join(rows))
    parts.append("<div class='card'><h2>The Register v5 proof rules</h2>"
                 "<ul><li>Site is <b>proven, never guessed</b> (feeding "
                 "switch, addressing plan, or ARP reporter).</li>"
                 "<li>Placement is <b>rack-first</b> from NetBox; naming "
                 "conventions where no rack exists (SEC number = closet "
                 "number; a classroom name-family stays classroom).</li>"
                 "<li>Cables only where the <b>edge port is proven</b> "
                 "(unique, least-loaded, &le;8 MACs, never an uplink).</li>"
                 "<li>A device is called not-live only on <b>&ge;2 "
                 "independent sources</b>.</li>"
                 "<li>Endpoints sit in <b>rooms/areas, never MDF/IDF</b>; "
                 "feeding switch + port is kept as connection data.</li>"
                 "<li><b>UPS is a first-class class</b> everywhere: "
                 "coverage, reconciliation, Excel.</li></ul></div>")
    parts.append("<div class='card'><h2>UPS by site</h2><table>"
                 "<tr><th>Site</th><th>UPS units</th><th>Closets with UPS</th>"
                 "</tr>")
    closets_by_site = {}
    for c in state["closets"]:
        if c["ups_count"]:
            closets_by_site[c["site"]] = closets_by_site.get(c["site"], 0) + 1
    for site in sorted(state["per_site"]):
        parts.append("<tr><td>%s</td><td>%d</td><td>%d</td></tr>"
                     % (esc(site.upper()), state["per_site"][site]["ups"],
                        closets_by_site.get(site, 0)))
    parts.append("</table><p class='small'>District total: %d UPS units "
                 "across %d closets (Register v5 field baseline: UPS "
                 "inventoried in 129 closets).</p></div>"
                 % (state["ups_total"], sum(closets_by_site.values())))
    parts.append(TAIL)
    return render_template_string("".join(parts))


# ---------------------------------------------------------------------------
# pages: LLDP / nmap / device info
# ---------------------------------------------------------------------------

@app.route("/lldp")
@login_required
def lldp_page():
    ld = get_lldp()
    parts = [HEAD, topbar(), "<h2>LLDP / CDP neighbor map</h2>"]
    if ld is None:
        parts.append("<div class='flash'>LibreNMS data could not be loaded."
                     "</div>" + TAIL)
        return render_template_string("".join(parts))
    rows_data = ld["neighbors"]
    # tracking: store a run whenever the neighbor table actually changes
    digest = hashlib.sha256(json.dumps(rows_data, sort_keys=True)
                            .encode()).hexdigest()
    runs = load_runs("lldp")
    if not runs or runs[-1].get("digest") != digest:
        store_run("lldp", {"user": session["user"], "digest": digest,
                           "neighbors": rows_data})
        parts.append("<div class='note'>Neighbor table captured as a new "
                     "tracking run (%d links).</div>" % len(rows_data))
    q = (request.args.get("q") or "").lower()
    shown = [r for r in rows_data
             if not q or q in (r["switch"] + r["ifname"] +
                               r["remote_hostname"] +
                               r["remote_platform"]).lower()]
    parts.append("<p class='small'>Source: LibreNMS polled LLDP/CDP links "
                 "(snapshot %s) - direct switch SSH is refused from this "
                 "host, so this is the polled copy of the same tables. "
                 "%d links total, %d shown.</p>"
                 % (esc(ld["snapshot_times"].get("lnms_links.json", "")),
                    len(rows_data), len(shown)))
    parts.append("<form method='get'><input type='text' name='q' "
                 "value='%s' placeholder='filter switch / neighbor'>"
                 "<button type='submit'>Filter</button></form>"
                 % esc(request.args.get("q", "")))
    rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (esc(r["switch"]), esc(r["ifname"]), esc(r["protocol"]),
           esc(r["remote_hostname"]), esc(r["remote_platform"]))
        for r in shown[:2000])
    parts.append("<table><tr><th>Switch</th><th>Port</th><th>Protocol</th>"
                 "<th>Neighbor</th><th>Platform</th></tr>%s</table>"
                 % rows)
    parts.append(TAIL)
    return render_template_string("".join(parts))


# Example scan ranges - replace with your own networks. Site ranges are
# appended automatically from the learned addressing plan when available.
def configured_scan_ranges():
    ranges = []
    for raw in env_value("NMAP_RANGES").split(","):
        if not raw.strip():
            continue
        try:
            net = ipaddress.ip_network(raw.strip(), strict=True)
            if net.version == 4 and net.prefixlen >= 16 and any(net.subnet_of(ipaddress.ip_network(r)) for r in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
                ranges.append((str(net), "Configured network"))
        except ValueError:
            continue
    return ranges


@app.route("/nmap", methods=["GET"])
@login_required
def nmap_page():
    state = get_state()
    ranges = configured_scan_ranges()
    if state and not state.get("configured_site_map") and not ranges:
        for octet, site in sorted(state["octet_sites"].items(),
                                  key=lambda kv: kv[1]):
            ranges.append(("10.%s.0.0/16" % octet,
                           "%s site network (a /16 - long run)" % site.upper()))
    opts = "".join("<option value='%s'>%s - %s</option>" % (r, r, label)
                   for r, label in ranges)
    runs = load_runs("nmap")
    last = ""
    if runs:
        r = runs[-1]
        last = ("<p class='small'>Last sweep: %s target %s (%s) - %d hosts "
                "up, by %s.</p>" % (esc(r["stored_at"]), esc(r["target"]),
                                    esc(r["profile"]), len(r["hosts"]),
                                    esc(r["user"])))
    body = (HEAD + topbar() + "<h2>nmap subnet discovery</h2>" + last +
            "<div class='card'><form method='post' action='%s'>"
            "<p>Range<br><select name='target'>%s</select></p>"
            "<p>or custom RFC1918 CIDR (/16 or smaller)<br>"
            "<input type='text' name='custom' placeholder='192.168.18.0/24'></p>"
            "<p>Profile<br><select name='profile'>"
            "<option value='ping'>Host discovery only (-sn, gentlest)</option>"
            "<option value='top' selected>Top 100 ports (-sT, -T3)</option>"
            "<option value='svc'>Top 100 ports + service versions (-sV)</option>"
            "</select></p>"
            "<button type='submit'>Run sweep</button></form>"
            "<p class='small'>Defaults are deliberately non-aggressive: "
            "timing T3, defined port lists, no OS fingerprinting. Every "
            "sweep is stored and written to the audit History.</p></div>"
            % (url_for("nmap_run"), opts) + TAIL)
    return render_template_string(body)


@app.route("/nmap/run", methods=["POST"])
@login_required
def nmap_run():
    target = (request.form.get("custom") or "").strip() \
        or request.form.get("target", "")
    profile = request.form.get("profile", "top")
    try:
        net = ipaddress.ip_network(target, strict=False)
        assert net.version == 4
        assert any(net.subnet_of(ipaddress.ip_network(r))
                   for r in ("10.0.0.0/8", "172.16.0.0/12",
                             "192.168.0.0/16"))
        assert net.prefixlen >= 16
    except Exception:
        flash("Invalid range - use a private (RFC1918) CIDR of /16 or smaller.")
        return redirect(url_for("nmap_page"))
    if profile not in ("ping", "top", "svc"):
        profile = "top"
    return _start_or_flash("nmap", [], target=str(net), profile=profile)


@app.route("/device-info", methods=["GET", "POST"])
@login_required
def device_info_page():
    result = None
    if request.method == "POST":
        ip = (request.form.get("ip") or "").strip()
        cls = request.form.get("cls", "cisco")
        try:
            ipaddress.ip_address(ip)
            assert cls in DEVICE_CLASSES
        except Exception:
            flash("Enter a valid IP and class.")
            return redirect(url_for("device_info_page"))
        result = device_info(ip, cls)
        audit("device_info", ip=ip, cls=cls, via=result.get("via", ""),
              result="ok" if result.get("ok") else "fail",
              error=(result.get("error") or "")[:160])
    opts = "".join("<option value='%s'>%s</option>" % (k, v["title"])
                   for k, v in DEVICE_CLASSES.items())
    body = [HEAD, topbar(), "<h2>Device info pull</h2>",
            "<div class='card'><form method='post'>"
            "<p>Device IP<br><input type='text' name='ip' required></p>"
            "<p>Class<br><select name='cls'>%s</select></p>"
            "<button type='submit'>Log in and pull info</button></form>"
            "<p class='small'>One login attempt with the standing "
            "credential for the class (Admin page). No retries. Pulls "
            "hostname, model, serial, version, uptime.</p></div>" % opts]
    if result is not None:
        if result.get("ok"):
            body.append("<div class='banner ok'><b>%s</b> (%s)<br>"
                        "Model: %s<br>Serial: %s<br>Version: %s<br>"
                        "Uptime: %s</div>"
                        % (esc(result.get("hostname", "")), esc(result["ip"]),
                           esc(result.get("model", "")),
                           esc(result.get("serial", "")),
                           esc(result.get("version", "")),
                           esc(result.get("uptime", ""))))
        else:
            body.append("<div class='banner bad'>Login/pull failed for %s: "
                        "%s</div>" % (esc(result.get("ip", "")),
                                      esc(result.get("error", ""))))
        if result.get("raw"):
            body.append("<h2>Raw output</h2><pre>%s</pre>"
                        % esc(result["raw"][:6000]))
    body.append(TAIL)
    return render_template_string("".join(body))


# ---------------------------------------------------------------------------
# pages: field verification + photos (writes go to NetBox; token-gated)
# ---------------------------------------------------------------------------

def write_gate():
    """True when NetBox writes are possible; otherwise the clear message."""
    return token_configured()


@app.route("/verify", methods=["GET"])
@login_required
def verify():
    state = get_state()
    parts = [HEAD, topbar(), "<h2>Verify rooms (field check)</h2>"]
    if state is None:
        parts.append("<div class='flash'>Data could not be loaded.</div>"
                     + TAIL)
        return render_template_string("".join(parts))
    if not write_gate():
        parts.append("<div class='banner warn'><b>Read-only right now.</b> "
                     "Confirming or correcting a room writes the Location "
                     "into NetBox itself, which needs the NetBox API token. "
                     "Until an admin pastes it on the Admin page, the "
                     "buttons below are disabled - nothing is queued in "
                     "the app, by design.</div>")
    sites = sorted({d["site"] for d in state["devices"] if d["site"]})
    site = request.args.get("site") or (sites[0] if sites else "")
    opts = "".join("<option value='%s'%s>%s</option>"
                   % (esc(s), " selected" if s == site else "", esc(s.upper()))
                   for s in sites)
    parts.append("<form method='get'><select name='site'>%s</select>"
                 "<button type='submit'>Show site</button></form>" % opts)
    devs = [d for d in state["devices"] if d["site"] == site]
    devs.sort(key=lambda d: (d["role"] != "access-point",
                             d["conn"]["peer"] if d["conn"] else "zzz",
                             d["name"]))
    rows = []
    for d in devs:
        feed = ("%s %s" % (d["conn"]["peer"], d["conn"]["peer_port"])
                if d["conn"] else "no connection recorded")
        hl = " <span class='badge live'>AP</span>" \
            if d["role"] == "access-point" else ""
        dis = "" if write_gate() else " disabled"
        rows.append(
            "<tr><td><b>%s</b>%s<br><span class='small'>%s | %s | S/N %s | "
            "%s | %s</span></td><td>%s</td>"
            "<td><form method='post' action='%s'>"
            "<input type='hidden' name='device' value='%s'>"
            "<input type='hidden' name='site' value='%s'>"
            "<input type='text' name='room' placeholder='Room / location' "
            "style='width:9em'>"
            "<button type='submit'%s>Save to NetBox</button></form></td></tr>"
            % (esc(d["name"]), hl, esc(d["type"]), esc(d["ip"]),
               esc(d["serial"]), esc(", ".join(d["macs"])), esc(d["role"]),
               esc(feed), url_for("verify_apply"), esc(d["name"]),
               esc(site), dis))
    parts.append("<table><tr><th>Device (APs first)</th><th>Data places "
                 "it at (feeding closet)</th><th>Verified room</th></tr>"
                 "%s</table>" % "".join(rows))
    parts.append("<p class='small'>The verified room is written to the "
                 "device's Location in NetBox - the app keeps no shadow "
                 "copy; the only local trace is the audit History entry.</p>")
    parts.append(TAIL)
    return render_template_string("".join(parts))


@app.route("/verify/apply", methods=["POST"])
@login_required
def verify_apply():
    device = request.form.get("device", "")
    room = (request.form.get("room") or "").strip()
    site = request.form.get("site", "")
    if not write_gate():
        audit("verify_blocked", device=device, room=room,
              reason="NetBox token not configured")
        flash("NetBox token not configured yet - room writes are disabled. "
              "Nothing was saved anywhere.")
        return redirect(url_for("verify", site=site))
    if not room:
        flash("Enter the verified room first.")
        return redirect(url_for("verify", site=site))
    out = subprocess.run([str(SCRIPTS_PY), str(BASE / "nbwrite.py"),
                          "set-location", device, room],
                         capture_output=True, text=True, timeout=120)
    try:
        res = json.loads(out.stdout.strip().splitlines()[-1])
    except Exception:
        res = {"ok": False, "error": out.stderr[-200:] or "unknown error"}
    if res.get("ok"):
        audit("verify_room", device=device, room=room, site=site)
        flash("Saved to NetBox: %s is now in location '%s'."
              % (device, room))
    else:
        flash("NetBox write failed: %s" % res.get("error", ""))
    return redirect(url_for("verify", site=site))


@app.route("/photos", methods=["GET"])
@login_required
def photos():
    state = get_state()
    parts = [HEAD, topbar(), "<h2>MDF / IDF photos</h2>"]
    if state is None:
        parts.append("<div class='flash'>Data could not be loaded.</div>"
                     + TAIL)
        return render_template_string("".join(parts))
    if not write_gate():
        parts.append("<div class='banner warn'><b>Read-only right now.</b> "
                     "Photos attach to the closet record <b>in NetBox</b> "
                     "(image attachments), which needs the NetBox API "
                     "token. Uploads are disabled until an admin pastes "
                     "it on the Admin page.</div>")
    sites = sorted({c["site"] for c in state["closets"]})
    site = request.args.get("site") or (sites[0] if sites else "")
    opts = "".join("<option value='%s'%s>%s</option>"
                   % (esc(s), " selected" if s == site else "", esc(s.upper()))
                   for s in sites)
    parts.append("<form method='get'><select name='site'>%s</select>"
                 "<button type='submit'>Show site</button></form>" % opts)
    dis = "" if write_gate() else " disabled"
    rows = []
    for c in [c for c in state["closets"] if c["site"] == site]:
        anchor = c["anchors"][0] if c["anchors"] else ""
        rows.append(
            "<tr><td><b>%s</b><br><span class='small'>anchors: %s</span></td>"
            "<td>%d</td><td>%s</td>"
            "<td><form method='post' action='%s' "
            "enctype='multipart/form-data'>"
            "<input type='hidden' name='device' value='%s'>"
            "<input type='hidden' name='site' value='%s'>"
            "<input type='file' name='photo' accept='image/*'>"
            "<button type='submit'%s>Upload to NetBox</button></form></td>"
            "</tr>"
            % (esc(c["closet"]), esc(", ".join(c["anchors"][:4])),
               c["fed"],
               "needs NetBox API to check" if not write_gate()
               else "see NetBox record",
               url_for("photos_upload"), esc(anchor), esc(site), dis))
    parts.append("<table><tr><th>Closet</th><th>Devices cabled</th>"
                 "<th>Photo verified</th><th>Attach photo</th></tr>"
                 "%s</table>" % "".join(rows))
    parts.append("<p class='small'>A closet counts as photo-verified when "
                 "NetBox holds at least one image attachment on its "
                 "record - the app stores nothing itself.</p>")
    parts.append(TAIL)
    return render_template_string("".join(parts))


@app.route("/photos/upload", methods=["POST"])
@login_required
def photos_upload():
    device = request.form.get("device", "")
    site = request.form.get("site", "")
    if not write_gate():
        audit("photo_blocked", device=device,
              reason="NetBox token not configured")
        flash("NetBox token not configured yet - photo uploads are "
              "disabled. Nothing was saved anywhere.")
        return redirect(url_for("photos", site=site))
    f = request.files.get("photo")
    if not f or not f.filename:
        flash("Choose a photo first.")
        return redirect(url_for("photos", site=site))
    tmp = BASE / "uploads_tmp"
    tmp.mkdir(exist_ok=True)
    path = tmp / ("%d-%s" % (int(time.time()),
                             os.path.basename(f.filename)))
    f.save(str(path))
    out = subprocess.run([str(SCRIPTS_PY), str(BASE / "nbwrite.py"),
                          "attach-photo", device, str(path)],
                         capture_output=True, text=True, timeout=120)
    path.unlink(missing_ok=True)
    try:
        res = json.loads(out.stdout.strip().splitlines()[-1])
    except Exception:
        res = {"ok": False, "error": out.stderr[-200:] or "unknown error"}
    if res.get("ok"):
        audit("photo_uploaded", device=device, site=site)
        flash("Photo attached to %s in NetBox." % device)
    else:
        flash("NetBox upload failed: %s" % res.get("error", ""))
    return redirect(url_for("photos", site=site))


# ---------------------------------------------------------------------------
# pages: changes (tracking)
# ---------------------------------------------------------------------------

@app.route("/changes")
@login_required
def changes():
    parts = [HEAD, topbar(), "<h2>Changes - run over run</h2>"]
    names = list(COLLECTORS) + ["nmap", "lldp", "deepscan"]
    sel = request.args.get("collector", "cameras")
    opts = "".join("<option value='%s'%s>%s</option>"
                   % (c, " selected" if c == sel else "", c)
                   for c in names)
    parts.append("<form method='get'><select name='collector'>%s</select>"
                 "<button type='submit'>Show</button></form>" % opts)
    runs = load_runs(sel)
    if len(runs) < 2:
        parts.append("<div class='card'>%d stored run(s) for %s - two are "
                     "needed to diff. Run a scan (or open the LLDP page / "
                     "run an nmap sweep) and come back.</div>"
                     % (len(runs), esc(sel)))
        parts.append(TAIL)
        return render_template_string("".join(parts))
    old, new = runs[-2], runs[-1]
    parts.append("<p class='small'>Comparing %s (by %s) with %s (by %s).</p>"
                 % (esc(old["stored_at"]), esc(old.get("user", "")),
                    esc(new["stored_at"]), esc(new.get("user", ""))))
    if sel == "deepscan":
        added, removed, changed = diff_named(
            old.get("records", []), new.get("records", []), key="key",
            fields=("login_ok", "model", "serial", "version", "ip", "site"))
        parts.append("<div class='card'><h2>Deep scan records</h2>"
                     "<p class='small'>New devices (%d): %s</p>"
                     "<p class='small'>Gone (%d): %s</p>"
                     "<p class='small'>Changed (%d): %s</p></div>"
                     % (len(added),
                        esc(", ".join(a.get("name") or a["key"]
                                      for a in added[:100])),
                        len(removed),
                        esc(", ".join(r.get("name") or r["key"]
                                      for r in removed[:100])),
                        len(changed),
                        esc("; ".join("%s %s" % (c["key"], c["fields"])
                                      for c in changed[:50]))))
    elif sel == "nmap":
        added, removed, changed = diff_named(old["hosts"], new["hosts"],
                                             key="ip")
    elif sel == "lldp":
        def keyf(r):
            return "%s %s" % (r["switch"], r["ifname"])
        om = {keyf(r): r for r in old["neighbors"]}
        nm = {keyf(r): r for r in new["neighbors"]}
        added = [nm[k] for k in nm if k not in om]
        removed = [om[k] for k in om if k not in nm]
        changed = [{"key": k, "fields": {"neighbor": (
            om[k]["remote_hostname"], nm[k]["remote_hostname"])}}
            for k in nm if k in om
            and om[k]["remote_hostname"] != nm[k]["remote_hostname"]]
        parts.append("<div class='card'><h2>New links (%d)</h2><p class='small'>"
                     "%s</p><h2>Gone links (%d)</h2><p class='small'>%s</p>"
                     "<h2>Changed neighbors (%d)</h2><p class='small'>%s</p>"
                     "</div>"
                     % (len(added),
                        esc(", ".join("%s %s -> %s" % (r["switch"], r["ifname"],
                                                       r["remote_hostname"])
                                      for r in added[:100])),
                        len(removed),
                        esc(", ".join("%s %s -> %s" % (r["switch"], r["ifname"],
                                                       r["remote_hostname"])
                                      for r in removed[:100])),
                        len(changed),
                        esc("; ".join("%s: %s -> %s"
                                      % (c["key"], c["fields"]["neighbor"][0],
                                         c["fields"]["neighbor"][1])
                                      for c in changed[:100]))))
        parts.append(TAIL)
        return render_template_string("".join(parts))
    if sel == "nmap":
        added, removed, changed = diff_named(old["hosts"], new["hosts"],
                                             key="ip")
        parts.append("<div class='card'><h2>Hosts</h2>"
                     "<p class='small'>New (%d): %s</p>"
                     "<p class='small'>Missing (%d): %s</p>"
                     "<p class='small'>Changed (%d): %s</p></div>"
                     % (len(added), esc(", ".join(a["ip"] for a in added)),
                        len(removed),
                        esc(", ".join(r["ip"] for r in removed)),
                        len(changed),
                        esc("; ".join("%s %s" % (c["key"], c["fields"])
                                      for c in changed[:50]))))
    elif sel in COLLECTORS:
        oi, ni = set(old.get("items", [])), set(new.get("items", []))
        added, removed, changed = diff_named(old.get("known", []),
                                             new.get("known", []))
        parts.append("<div class='card'><h2>Would-add list</h2>"
                     "<p class='small'>New since previous run (%d): %s</p>"
                     "<p class='small'>Gone since previous run (%d): %s</p>"
                     "</div>"
                     % (len(ni - oi), esc("; ".join(sorted(ni - oi)[:100])),
                        len(oi - ni), esc("; ".join(sorted(oi - ni)[:100]))))
        parts.append("<div class='card'><h2>Known devices in NetBox</h2>"
                     "<p class='small'>Added (%d): %s</p>"
                     "<p class='small'>Removed (%d): %s</p>"
                     "<p class='small'>Changed (%d): %s</p></div>"
                     % (len(added),
                        esc(", ".join(a["name"] for a in added[:100])),
                        len(removed),
                        esc(", ".join(r["name"] for r in removed[:100])),
                        len(changed),
                        esc("; ".join("%s %s" % (c["key"], c["fields"])
                                      for c in changed[:50]))))
    parts.append(TAIL)
    return render_template_string("".join(parts))


# ---------------------------------------------------------------------------
# pages: admin (settings + users)
# ---------------------------------------------------------------------------

@app.route("/admin", methods=["GET"])
@login_required
@admin_required
def admin():
    shown = session.pop("shown_temp", None)
    env = read_env_file()
    meta = load_meta()
    parts = [HEAD, topbar(), "<h2>Admin - settings</h2>"]
    if shown:
        parts.append("<div class='banner ok'>Temporary password for "
                     "<b>%s</b> (shown once - hand it over now, it is not "
                     "stored anywhere):<br><b style='font-size:1.2em'>%s</b>"
                     "</div>" % (esc(shown[0]), esc(shown[1])))
    parts.append("<div class='card'><form method='post' action='%s'>"
                 % url_for("admin_settings"))
    for key, label, _secret in SETTINGS:
        is_set = bool(env.get(key))
        m = meta.get(key, {})
        meta_txt = ""
        if m:
            meta_txt = " - last changed by %s at %s" % (m.get("by", ""),
                                                       m.get("at", ""))
        parts.append(
            "<p><b>%s</b> <span class='badge %s'>%s</span>"
            "<span class='small'>%s%s</span><br>"
            "<input type='password' name='set_%s' autocomplete='off' "
            "placeholder='leave blank = unchanged'> "
            "<label class='small'><input type='checkbox' name='clear_%s' "
            "style='width:auto'> clear</label></p>"
            % (esc(label), "live" if is_set else "blocked",
               "Set" if is_set else "Not set", esc(key), esc(meta_txt),
               key, key))
    parts.append("<button type='submit'>Save settings</button></form>"
                 "<p class='small'>Values are write-only: they go to the "
                 "scripts' .env (mode 600), are re-read to confirm, and "
                 "take effect on the next run. Every change is written to "
                 "the audit History - never the value.</p></div>")
    chk = meta.get("__netbox_check")
    if not env.get("NETBOX_API_TOKEN"):
        nb_line = ("<p><span class='badge blocked'>Not configured</span> "
                   "No token saved - Add, room corrections and photo "
                   "uploads stay disabled.</p>")
    elif chk and chk.get("ok"):
        nb_line = ("<p><span class='badge live'>Connected</span> "
                   "Authenticated as <b>%s</b> - write permission: "
                   "<b>%s</b>.<br><span class='small'>Checked %s by %s."
                   "</span></p>"
                   % (esc(chk.get("user", "?")), esc(chk.get("write", "")),
                      esc(chk.get("at", "")), esc(chk.get("by", ""))))
    elif chk:
        nb_line = ("<p><span class='badge blocked'>Check failed</span> "
                   "%s<br><span class='small'>Checked %s by %s.</span></p>"
                   % (esc(chk.get("error", "")), esc(chk.get("at", "")),
                      esc(chk.get("by", ""))))
    else:
        nb_line = ("<p><span class='badge snap'>Not checked yet</span> "
                   "A token is saved but has not been live-checked.</p>")
    parts.append("<div class='card'><h2>NetBox API connection</h2>"
                 + nb_line +
                 "<form method='post' action='%s'>"
                 "<button type='submit'>Test connection now</button>"
                 "</form>"
                 "<p class='small'>Saving a token in the form above runs "
                 "this same live check immediately (read-only - it never "
                 "creates or changes anything in NetBox).</p></div>"
                 % url_for("admin_netbox_test"))
    users = load_users()
    rows = []
    for name in sorted(users):
        r = users[name]
        rows.append(
            "<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td>"
            "<td><form method='post' action='%s' style='display:inline'>"
            "<input type='hidden' name='user' value='%s'>"
            "<button type='submit'>Reset password</button></form> "
            "<form method='post' action='%s' style='display:inline'>"
            "<input type='hidden' name='user' value='%s'>"
            "<button type='submit'>%s</button></form></td></tr>"
            % (esc(name), esc(r["role"]), esc(r["email"] or "-"),
               "DISABLED" if r["disabled"] else "active",
               "yes" if r["must_change"] else "no",
               esc(r["last_login"] or "-"),
               url_for("admin_reset"), esc(name),
               url_for("admin_toggle"), esc(name),
               "Enable" if r["disabled"] else "Disable"))
    parts.append("<div class='card'><h2>Accounts</h2><table><tr><th>User</th>"
                 "<th>Role</th><th>Email</th><th>Status</th>"
                 "<th>Must change</th><th>Last login</th><th>Actions</th>"
                 "</tr>%s</table>"
                 "<h2>Create account</h2><form method='post' action='%s'>"
                 "<p>Username<br><input type='text' name='username' required></p>"
                 "<p>Role<br><select name='role'><option>operator</option>"
                 "<option>admin</option></select></p>"
                 "<p>Email (for password resets)<br>"
                 "<input type='email' name='email'></p>"
                 "<button type='submit'>Create (generates a temporary "
                 "password)</button></form></div>"
                 % ("".join(rows), url_for("admin_create")))
    parts.append(TAIL)
    return render_template_string("".join(parts))


@app.route("/admin/settings", methods=["POST"])
@login_required
@admin_required
def admin_settings():
    env = read_env_file()
    meta = load_meta()
    changed = []
    for key, _label, _s in SETTINGS:
        if request.form.get("clear_%s" % key):
            if env.get(key):
                env[key] = ""
                changed.append(key)
            continue
        val = request.form.get("set_%s" % key, "")
        if val:
            env[key] = val
            changed.append(key)
    if changed:
        write_env_file(env)
        back = read_env_file()
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        failed = []
        for key in changed:
            want = env.get(key, "")
            if back.get(key, "") != want:
                failed.append(key)
                continue
            meta[key] = {"by": session["user"], "at": now}
            audit("admin_update", key=key)
        save_meta(meta)
        if "NETBOX_API_TOKEN" in changed:
            newtok = back.get("NETBOX_API_TOKEN", "")
            if newtok:
                chk = netbox_auth_check(newtok)
                chk["at"] = now
                chk["by"] = session["user"]
                meta["__netbox_check"] = chk
                save_meta(meta)
                audit("netbox_check", ok=chk["ok"],
                      nb_user=chk.get("user", ""),
                      write=chk.get("write", ""),
                      error=chk.get("error", "")[:120])
                if chk["ok"]:
                    flash("NetBox API: Connected as %s - write "
                          "permission: %s"
                          % (chk["user"], chk["write"]))
                else:
                    flash("NetBox API check FAILED: %s" % chk["error"])
            else:
                meta.pop("__netbox_check", None)
                save_meta(meta)
        if failed:
            flash("Saved, but re-read did not confirm: %s"
                  % ", ".join(failed))
        else:
            flash("Settings applied (re-read confirmed): %s"
                  % ", ".join(changed))
    else:
        flash("Nothing changed.")
    return redirect(url_for("admin"))


@app.route("/admin/netbox-test", methods=["POST"])
@login_required
@admin_required
def admin_netbox_test():
    tok = env_value("NETBOX_API_TOKEN")
    if not tok:
        flash("No NetBox token is set - nothing to test.")
        return redirect(url_for("admin"))
    chk = netbox_auth_check(tok)
    chk["at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    chk["by"] = session["user"]
    meta = load_meta()
    meta["__netbox_check"] = chk
    save_meta(meta)
    audit("netbox_check", ok=chk["ok"], nb_user=chk.get("user", ""),
          write=chk.get("write", ""), error=chk.get("error", "")[:120])
    if chk["ok"]:
        flash("NetBox API: Connected as %s - write permission: %s"
              % (chk["user"], chk["write"]))
    else:
        flash("NetBox API check FAILED: %s" % chk["error"])
    return redirect(url_for("admin"))


@app.route("/admin/create", methods=["POST"])
@login_required
@admin_required
def admin_create():
    users = load_users()
    name = (request.form.get("username") or "").strip()
    role = request.form.get("role", "operator")
    email = (request.form.get("email") or "").strip()
    if not name or name in users or role not in ("admin", "operator"):
        flash("Invalid or duplicate username.")
        return redirect(url_for("admin"))
    temp = secrets.token_urlsafe(12)
    users[name] = {"hash": generate_password_hash(temp), "role": role,
                   "email": email, "disabled": False, "must_change": True,
                   "last_login": "", "last_ip": "", "fails": 0,
                   "locked_until": 0, "sv": 1, "reset": None}
    save_users(users)
    audit("admin_user_create", target=name, role=role)
    session["shown_temp"] = (name, temp)
    return redirect(url_for("admin"))


@app.route("/admin/reset", methods=["POST"])
@login_required
@admin_required
def admin_reset():
    users = load_users()
    name = request.form.get("user", "")
    if name not in users:
        return redirect(url_for("admin"))
    temp = secrets.token_urlsafe(12)
    users[name]["hash"] = generate_password_hash(temp)
    users[name]["must_change"] = True
    users[name]["fails"] = 0
    users[name]["locked_until"] = 0
    users[name]["reset"] = None
    users[name]["sv"] = int(users[name].get("sv", 1)) + 1
    save_users(users)
    audit("admin_user_reset", target=name)
    session["shown_temp"] = (name, temp)
    return redirect(url_for("admin"))


@app.route("/admin/toggle", methods=["POST"])
@login_required
@admin_required
def admin_toggle():
    users = load_users()
    name = request.form.get("user", "")
    if name in users and name != session["user"]:
        users[name]["disabled"] = not users[name]["disabled"]
        if users[name]["disabled"]:
            users[name]["sv"] = int(users[name].get("sv", 1)) + 1
        save_users(users)
        audit("admin_user_toggle", target=name,
              disabled=users[name]["disabled"])
    return redirect(url_for("admin"))


# ---------------------------------------------------------------------------
# pages: history
# ---------------------------------------------------------------------------

@app.route("/history")
@login_required
def history():
    rows = []
    for r in read_history(300):
        action = r.get("action", "")
        if action == "excel" or action == "excel_verified":
            detail = "%s devices, %s site sheets" % (r.get("devices"),
                                                     r.get("sheets"))
            if action == "excel_verified":
                detail += ", %s differences" % r.get("differences")
        elif action in ("scan", "apply"):
            bits = []
            for c, s in r.get("summaries", {}).items():
                bits.append("%s: new %d (seen %d, skipped %d, errors %d)"
                            % (c, s["new"], s["seen"], s["skipped"],
                               s["errors"]))
            detail = "; ".join(bits) or "(no summary - see output)"
        else:
            skip = {"ts", "user", "action", "collectors", "summaries",
                    "exit_codes", "duration_s"}
            bits = ["%s=%s" % (k, v) for k, v in r.items()
                    if k not in skip and v not in ("", None)]
            detail = "; ".join(bits)
        rows.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
                    "<td>%s</td></tr>" % (esc(r.get("ts", "")),
                                          esc(r.get("user", "")),
                                          esc(action),
                                          esc(", ".join(r.get("collectors",
                                                                []))),
                                          esc(detail)))
    body = (HEAD + topbar() + "<h2>History / audit</h2><table><tr>"
            "<th>When</th><th>Who</th><th>Action</th><th>Collectors</th>"
            "<th>Result</th></tr>" + "".join(rows) + "</table>" + TAIL)
    return render_template_string(body)


# ---------------------------------------------------------------------------
# deep scan: find -> login -> info as ONE chained pipeline per device
# ---------------------------------------------------------------------------

DEEPSCAN_CAP = 30


def guess_class(rec, ssh_hosts=()):
    text = " ".join(str(rec.get(k) or "")
                    for k in ("role", "type", "mfr")).lower()
    if "switch" in text:
        return "cisco"
    if any(w in text for w in ("server", "linux", "virtual", "host",
                               "storage", "nas")):
        return "linux"
    if rec.get("ip") in ssh_hosts:
        # No NetBox class data, but the latest nmap port scan saw an SSH
        # service here - try the standing Linux credential once.
        return "linux"
    return None


def run_deepscan(job):
    import xml.etree.ElementTree as ET
    scope_type, scope_value = job["scope_type"], job["scope_value"]
    state = get_state()
    ld = get_lldp()
    cands = {}

    def add(key, via, **kw):
        rec = cands.get(key)
        if rec is None:
            rec = {"key": key, "name": "", "ip": "", "mac": "", "type": "",
                   "role": "", "mfr": "", "site": "", "found_via": []}
            cands[key] = rec
        if via not in rec["found_via"]:
            rec["found_via"].append(via)
        for k, v in kw.items():
            if v and not rec.get(k):
                rec[k] = v
        return rec

    net = None
    if scope_type == "subnet":
        net = ipaddress.ip_network(scope_value)

    def in_scope(d):
        if scope_type == "site":
            return d["site"] == scope_value
        if not d["ip"]:
            return False
        try:
            return ipaddress.ip_address(d["ip"].split("/")[0]) in net
        except Exception:
            return False

    # ---- FIND: NetBox records -------------------------------------------
    site_switches = set()
    if state:
        for d in state["devices"]:
            if not in_scope(d):
                continue
            bare = d["ip"].split("/")[0] if d["ip"] else ""
            add(bare or d["name"], "NetBox", name=d["name"], ip=bare,
                mac=", ".join(d["macs"]), type=d["type"], role=d["role"],
                mfr=d.get("mfr", ""), site=d["site"])
            if "switch" in (d["role"] + " " + d["type"]).lower():
                site_switches.add(d["name"])
    # ---- FIND: LLDP/CDP neighbors ----------------------------------------
    if ld and state:
        by_name = {d["name"]: d for d in state["devices"]}
        for n in ld["neighbors"]:
            remote = n["remote_hostname"]
            if remote in by_name and in_scope(by_name[remote]):
                d = by_name[remote]
                add(d["ip"] or d["name"], "LLDP")
            elif scope_type == "site" and n["switch"] in site_switches \
                    and remote:
                add(remote, "LLDP", name=remote,
                    type=n["remote_platform"], site=scope_value)
    # ---- FIND: API collectors (latest stored runs) ------------------------
    for cname in COLLECTORS:
        runs = load_runs(cname)
        if not runs:
            continue
        known_names = {k["name"] for k in runs[-1].get("known", [])}
        for rec in cands.values():
            if rec["name"] in known_names:
                via = "API:" + cname
                if via not in rec["found_via"]:
                    rec["found_via"].append(via)
    # ---- FIND: fresh nmap ping sweep (subnet scope) -----------------------
    if scope_type == "subnet":
        try:
            proc = subprocess.run(["nmap", "-oX", "-", "-T3", "-sn",
                                   scope_value],
                                  capture_output=True, text=True,
                                  timeout=JOB_TIMEOUT)
            root = ET.fromstring(proc.stdout)
            for h in root.iter("host"):
                st = h.find("status")
                if st is None or st.get("state") != "up":
                    continue
                ip = mac = ""
                for a in h.iter("address"):
                    if a.get("addrtype") == "ipv4":
                        ip = a.get("addr")
                    elif a.get("addrtype") == "mac":
                        mac = a.get("addr")
                if ip:
                    add(ip, "nmap", ip=ip, mac=mac)
        except Exception as e:
            job["lines"].append("deepscan nmap find error: %s" % e)
    # ---- LOGIN + GET INFO (one attempt per device, standing class) --------
    ssh_hosts = set()
    nmap_runs = load_runs("nmap")
    if nmap_runs:
        for h in nmap_runs[-1].get("hosts", []):
            if any(p.startswith("22/") for p in h.get("ports", [])):
                ssh_hosts.add(h["ip"])
    attempts = 0
    logged = 0
    for rec in sorted(cands.values(), key=lambda r: r["name"] or r["key"]):
        cls = guess_class(rec, ssh_hosts)
        rec["login_class"] = cls or ""
        rec["login_ok"] = None
        rec["login_error"] = ""
        rec["hostname"] = rec["model"] = rec["serial"] = ""
        rec["version"] = rec["uptime"] = ""
        if not rec["ip"]:
            rec["login_error"] = "no IP recorded - cannot attempt login"
        elif not cls:
            rec["login_error"] = ("no standing credential class for this "
                                  "device type")
        elif attempts >= DEEPSCAN_CAP:
            rec["login_error"] = ("login attempt cap (%d) reached for "
                                  "this run" % DEEPSCAN_CAP)
        else:
            attempts += 1
            info = device_info(rec["ip"], cls)
            rec["login_ok"] = bool(info.get("ok"))
            rec["via"] = info.get("via", "")
            if info.get("ok"):
                logged += 1
                for f in ("hostname", "model", "serial", "version",
                          "uptime"):
                    rec[f] = info.get(f, "")
            else:
                rec["login_error"] = (info.get("error") or "")[:160]
    records = sorted(cands.values(), key=lambda r: r["name"] or r["key"])
    result = {"scope_type": scope_type, "scope_value": scope_value,
              "records": records, "found": len(records),
              "attempted": attempts, "logged_in": logged}
    store_run("deepscan", {"user": job["user"], **result})
    audit("deepscan", user=job["user"],
          scope="%s:%s" % (scope_type, scope_value), found=len(records),
          attempted=attempts, logged_in=logged)
    job["lines"].append("Deep scan %s %s: found %d, login attempted %d, "
                        "logged in %d" % (scope_type, scope_value,
                                          len(records), attempts, logged))


@app.route("/deep-scan", methods=["GET"])
@login_required
def deep_scan_page():
    state = get_state()
    parts = [HEAD, topbar(), "<h2>Deep scan - find, log in, pull info</h2>"]
    sites = sorted({d["site"] for d in state["devices"] if d["site"]}) \
        if state else []
    opts = "".join("<option value='%s'>%s</option>" % (esc(s), esc(s.upper()))
                   for s in sites)
    parts.append(
        "<div class='card'><form method='post' action='%s'>"
        "<p>Scope<br><label><input type='radio' name='scope_type' "
        "value='site' checked style='width:auto'> Site</label> "
        "<label><input type='radio' name='scope_type' value='subnet' "
        "style='width:auto'> Subnet</label></p>"
        "<p>Site<br><select name='site'>%s</select></p>"
        "<p>or subnet (10.x, /16 or smaller)<br>"
        "<input type='text' name='subnet' placeholder='192.168.31.0/24'></p>"
        "<button type='submit'>Run deep scan</button></form>"
        "<p class='small'>One chained pipeline per device: FIND it "
        "(NetBox records, LLDP/CDP neighbors, the API collectors' latest "
        "runs, and - for a subnet - a fresh nmap ping sweep), then LOG IN "
        "with the standing credential for its class (one attempt, never "
        "retried), then GET INFO (hostname, model, serial, version, "
        "uptime) merged into the device's single record. Devices that "
        "cannot be logged into stay in the results with the outcome "
        "stated. At most %d logins per run. The merged records feed the "
        "Changes diff and the Verified Excel's Deep Scan sheet.</p></div>"
        % (url_for("deep_scan_run"), opts, DEEPSCAN_CAP))
    runs = load_runs("deepscan")
    if runs:
        r0 = runs[-1]
        parts.append("<h2>Latest run - %s (%s %s, by %s)</h2>"
                     "<p class='small'>Found %d - login attempted %d - "
                     "logged in %d.</p>"
                     % (esc(r0["stored_at"]), esc(r0["scope_type"]),
                        esc(r0["scope_value"]), esc(r0.get("user", "")),
                        r0["found"], r0["attempted"], r0["logged_in"]))
        rows = []
        for rec in r0["records"]:
            if rec.get("login_ok") is True:
                login = "<span class='badge live'>OK</span> %s class%s" \
                    % (esc(rec.get("login_class", "")),
                       " (legacy OpenSSH)" if rec.get("via") == "openssh-legacy"
                       else "")
            elif rec.get("login_ok") is False:
                login = "<span class='badge blocked'>FAILED</span> %s: %s" \
                    % (esc(rec.get("login_class", "")),
                       esc(rec.get("login_error", "")))
            else:
                login = "<span class='badge snap'>not attempted</span> %s" \
                    % esc(rec.get("login_error", ""))
            info = rec.get("hostname") or rec.get("model") or ""
            detail = " | ".join(x for x in (
                rec.get("hostname", ""), rec.get("model", ""),
                rec.get("serial", ""), rec.get("version", ""),
                rec.get("uptime", "")) if x) or "-"
            rows.append("<tr><td><b>%s</b><br><span class='small'>%s | "
                        "%s</span></td><td>%s</td><td>%s</td><td>%s</td>"
                        "<td>%s</td></tr>"
                        % (esc(rec.get("name") or rec["key"]),
                           esc(rec.get("type", "")), esc(rec.get("site", "")),
                           esc(rec.get("ip", "")),
                           esc(", ".join(rec.get("found_via", []))),
                           login, esc(detail)))
            del info
        parts.append("<table><tr><th>Device</th><th>IP</th><th>Found via</th>"
                     "<th>Login</th><th>Info pulled</th></tr>%s</table>"
                     % "".join(rows))
    parts.append(TAIL)
    return render_template_string("".join(parts))


@app.route("/deep-scan/run", methods=["POST"])
@login_required
def deep_scan_run():
    scope_type = request.form.get("scope_type", "site")
    if scope_type == "subnet":
        raw = (request.form.get("subnet") or "").strip()
        try:
            net = ipaddress.ip_network(raw, strict=False)
            assert net.version == 4
            assert any(net.subnet_of(ipaddress.ip_network(r))
                       for r in ("10.0.0.0/8", "172.16.0.0/12",
                                 "192.168.0.0/16"))
            assert net.prefixlen >= 16
        except Exception:
            flash("Invalid subnet - use a private (RFC1918) CIDR of /16 or smaller.")
            return redirect(url_for("deep_scan_page"))
        return _start_or_flash("deepscan", [], scope_type="subnet",
                               scope_value=str(net))
    site = request.form.get("site", "")
    if not site:
        flash("Pick a site.")
        return redirect(url_for("deep_scan_page"))
    return _start_or_flash("deepscan", [], scope_type="site",
                           scope_value=site)


@app.errorhandler(500)
def on_500(e):
    return "Internal error in the discovery web app: %s" % e, 500


if __name__ == "__main__":
    import ssl as _ssl
    from waitress import create_server
    host = os.environ.get("NBW_HOST", "127.0.0.1")
    port = int(os.environ.get("NBW_PORT", "8080"))
    server = create_server(app, host=host, port=port)
    if CERT_FILE.exists() and KEY_FILE.exists():
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(CERT_FILE), str(KEY_FILE))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.run()
