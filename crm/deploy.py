#!/usr/bin/env python3
"""Install or update the WhatsApp portal in the live CRM.

  python3 crm/deploy.py plan     # show what would change, change nothing
  python3 crm/deploy.py apply    # create/update doctypes, scripts, web page, access rows

Never deletes anything. Leaves the master switch and every journey OFF. Needs FRAPPE_API_KEY / FRAPPE_API_SECRET.
Access rows: one per eligible Reports Hub login (logins.json). A random portal token is sealed (RSA-OAEP SHA-256)
to the login's public key, so only someone with that login's password can open it. Existing tokens are kept.
"""
import base64, hashlib, json, os, secrets, sys, urllib.parse, urllib.request
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

sys.path.insert(0, os.path.dirname(__file__))
from doctypes import DOCTYPES, PERM  # noqa: E402

BASE = "https://gemseducation.m.frappe.cloud"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGINS = "https://raw.githubusercontent.com/gemseducationindia/gems-team-productivity/main/logins.json"
H = {"Authorization": "token %s:%s" % (os.environ["FRAPPE_API_KEY"], os.environ["FRAPPE_API_SECRET"]),
     "Content-Type": "application/json", "Accept": "application/json"}
API_SCRIPT = "GEMS WhatsApp portal API"
ENGINE_SCRIPT = "GEMS WhatsApp engine (every 10 min, 9 am-7 pm)"
CRON = "*/10 9-18 * * *"
ROUTE = "whatsapp"
# usernames we know, only to label access rows (the hub keeps names sealed)
KNOWN = ["Admin", "Corporate", "Centraldesk", "Indirapuram", "Gurugram", "Varanasi", "Raipur", "Vikhroli", "Kalyan", "Jodhpur",
         "Lucknow", "Coimbatore", "GMSKochi", "GMAKochi"]  # shared logins only; personal logins get "<campus> login <id>"

APPLY = len(sys.argv) > 1 and sys.argv[1] == "apply"


def call(method, path, body=None):
    path = path.replace(" ", "%20")
    req = urllib.request.Request(BASE + path, method=method, headers=H, data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise SystemExit("%s %s -> %s %s" % (method, path, e.code, e.read()[:600]))


def q(name):
    return urllib.parse.quote(name, safe="")


def get(doctype, name):
    r = call("GET", "/api/resource/%s/%s" % (q(doctype), q(name)))
    return r and r.get("data")


def find(doctype, filters, fields=("name",)):
    r = call("GET", "/api/resource/%s?filters=%s&fields=%s&limit_page_length=0" % (q(doctype), q(json.dumps(filters)), q(json.dumps(list(fields)))))
    return (r or {}).get("data") or []


def do(label, method, path, body):
    print(("APPLY " if APPLY else "PLAN  ") + label)
    if APPLY:
        return call(method, path, body)


def doctypes():
    for d in DOCTYPES:
        cur = get("DocType", d["name"])
        if not cur:
            body = {"doctype": "DocType", "name": d["name"], "module": "Custom", "custom": 1, "issingle": d.get("issingle", 0),
                    "autoname": d.get("autoname", ""), "title_field": d.get("title_field", ""), "track_changes": 0,
                    "fields": d["fields"], "permissions": PERM, "naming_rule": "By fieldname" if str(d.get("autoname", "")).startswith("field:") else ("Random" if d.get("autoname") == "hash" else "")}
            do("create doctype " + d["name"], "POST", "/api/resource/DocType", body)
            continue
        have = {f["fieldname"] for f in cur.get("fields", [])}
        miss = [f for f in d["fields"] if f["fieldname"] not in have]
        if miss:
            do("add fields %s to %s" % ([f["fieldname"] for f in miss], d["name"]), "PUT", "/api/resource/DocType/" + q(d["name"]),
               {"fields": cur["fields"] + miss})


def settings():
    s = get("GEMS WA Settings", "GEMS WA Settings") if not APPLY or True else None
    if s and s.get("per_run"):
        return
    do("settings defaults (master switch OFF)", "PUT", "/api/resource/GEMS WA Settings/GEMS WA Settings",
       {"master_switch": 0, "send_start": 9, "send_end": 19, "daily_cap": 1, "per_run": 150, "cost_marketing": 0.8631, "cost_utility": 0.115})


def scripts():
    api = open(os.path.join(ROOT, "crm/scripts/api.py")).read()
    eng = open(os.path.join(ROOT, "crm/scripts/engine.py")).read()
    want = [
        (API_SCRIPT, {"script_type": "API", "api_method": "gems_waj", "allow_guest": 1, "script": api, "disabled": 0}),
        (ENGINE_SCRIPT, {"script_type": "Scheduler Event", "event_frequency": "Cron", "cron_format": CRON, "script": eng, "disabled": 0}),
    ]
    for name, body in want:
        cur = get("Server Script", name)
        if not cur:
            do("create server script " + name, "POST", "/api/resource/Server Script", dict(body, name=name, doctype="Server Script"))
        elif any(cur.get(k) != v for k, v in body.items()):
            do("update server script " + name, "PUT", "/api/resource/Server Script/" + q(name), body)


def page():
    html = open(os.path.join(ROOT, "portal/app.html")).read()
    js = open(os.path.join(ROOT, "portal/app.js")).read()
    css = open(os.path.join(ROOT, "portal/app.css")).read()
    assert "</script" not in js.lower()
    body = {"title": "GEMS WhatsApp", "route": ROUTE, "published": 1, "content_type": "HTML", "main_section_html": html,
            "javascript": js, "css": css, "insert_style": 1, "full_width": 1, "show_title": 0, "dynamic_template": 0,
            "meta_title": "GEMS WhatsApp", "meta_description": "GEMS admissions WhatsApp portal"}
    cur = find("Web Page", [["route", "=", ROUTE]])
    if not cur:
        do("create web page /" + ROUTE, "POST", "/api/resource/Web Page", body)
    else:
        do("update web page /" + ROUTE, "PUT", "/api/resource/Web Page/" + q(cur[0]["name"]), body)


def uid(u):
    return hashlib.sha256(("gems-productivity:" + u.lower()).encode()).hexdigest()[:32]


def access():
    L = json.loads(urllib.request.urlopen(LOGINS, timeout=60).read())
    names = {uid(u): u for u in KNOWN}
    terrs = {t["name"] for t in find("CRM Territory", [["is_group", "=", 0]])}
    have = {r["name"]: r for r in find("GEMS WA Portal Access", [], ("name", "role", "scope", "token"))}
    for k, e in L.items():
        c = e.get("campuses")
        if e.get("service") or c == "counsellor":
            continue  # counsellor and service logins get no access
        if e.get("admin"):
            role, scope = "admin", "all"
        elif c == "all" or (c == "central" and e.get("manager")):
            role, scope = "all", "all"
        elif isinstance(c, list) and c:
            ok = [t for t in c if t in terrs]
            if not ok:
                continue
            role, scope = "campus", json.dumps(ok)
        else:
            continue
        label = names.get(k) or (role if role != "campus" else ", ".join(t.split(" - ")[-1] for t in json.loads(scope))) + " login " + k[:4]
        cur = have.get(k)
        if cur and cur.get("role") == role and cur.get("scope") == scope:
            continue
        if cur:
            do("update access %s (%s)" % (label, role), "PUT", "/api/resource/GEMS WA Portal Access/" + k, {"role": role, "scope": scope})
            continue
        token = secrets.token_urlsafe(32)
        pub = serialization.load_der_public_key(base64.b64decode(e["pub"]))
        sealed = base64.b64encode(pub.encrypt(token.encode(), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))).decode()
        do("create access %s (%s)" % (label, role), "POST", "/api/resource/GEMS WA Portal Access",
           {"login_id": k, "label": label, "role": role, "scope": scope, "token": token, "sealed": sealed, "enabled": 1})


if __name__ == "__main__":
    doctypes()
    if APPLY or get("DocType", "GEMS WA Settings"):
        settings()
    scripts()
    page()
    if APPLY or get("DocType", "GEMS WA Portal Access"):
        access()
    else:
        print("PLAN  access rows for eligible hub logins (after doctypes exist)")
    print("done" if APPLY else "plan only, nothing changed")
