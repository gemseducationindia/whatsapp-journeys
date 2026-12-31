"""GEMS WhatsApp portal engine. Runs only in GitHub Actions of this repo; the portal page is GitHub Pages.

Nothing lives in the CRM except what it already has: this job READS leads, deals, calls, WhatsApp messages and templates
through the CRM API, and WRITES only WhatsApp Messages (a send), CRM Tasks, FCRM Notes, a lead status (journey steps)
and new WhatsApp Templates (submitted to Meta by the CRM's WhatsApp app).

  python wa.py run    every 10 min (started by a CRM timer, once Jay OKs it): read CRM, run journeys + broadcasts, publish
  python wa.py cmd    a click on the page (workflow wa-cmd.yml, input WA_DATA sealed to this engine), then publish

Journeys, runs, broadcasts, opt-outs, settings: state.json on branch wa-state, AES-GCM encrypted with a key derived from CRM_TOKEN.
What the page shows: data.json on branch wa-data, sealed per hub login (admins/all-campus logins see all; school logins only
their campuses; counsellor and service logins get nothing). The repo is PUBLIC: logs print counts only.
Nothing sends while the master switch is off (default).

Secrets: CRM_TOKEN ("key:secret" of a CRM API user; the engine's own keys are derived from it), optional META_WA_TOKEN.
"""
import base64, gzip, hashlib, hmac, json, os, re, secrets, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone

IST = timezone(timedelta(hours=5, minutes=30))
BASE = "https://gemseducation.m.frappe.cloud"
ACC = "GEMS Education India - Production"
PHONE_ID = "1468667646325693"
LOGINS_URL = "https://raw.githubusercontent.com/gemseducationindia/gems-team-productivity/main/logins.json"
AUDIT_LOGINS_URL = "https://raw.githubusercontent.com/gemseducationindia/gems-marketing-audit/main/logins.json"   # marketing agency logins
WA_NUMBER = "917738797874"   # the CRM's WhatsApp API number
REPO = os.environ.get("GITHUB_REPOSITORY", "gemseducationindia/whatsapp-journeys")
STOP_WORDS = ("STOP", "UNSUBSCRIBE", "STOP ALL", "OPT OUT", "OPTOUT")
DEFAULT_SETTINGS = {"master_switch": 0, "send_start": 9, "send_end": 19, "daily_cap": 1, "per_run": 150,
                    "cost_marketing": 0.8631, "cost_utility": 0.115}
TEST_LEAD, TEST_DEAL = "CRM-LEAD-2026-03912", "00092"
LOG = []
b64e = lambda b: base64.b64encode(b).decode()
b64d = base64.b64decode


def now(): return datetime.now(IST).replace(tzinfo=None)
def fmt(d): return d.strftime("%Y-%m-%d %H:%M:%S")
def parse(s): return datetime.strptime(str(s)[:19], "%Y-%m-%d %H:%M:%S") if s else None
def ten(p): d = re.sub(r"\D", "", str(p or "")); return d[-10:] if len(d) >= 10 else ""
def say(*a): print(now().strftime("%H:%M:%S"), *a, flush=True)   # public log: counts only


# ---------------- secrets and crypto ----------------
def seed():
    """Everything the engine keeps secret is derived from the CRM_TOKEN secret (one secret to set). New CRM token = new keys:
    the encrypted state then starts empty and admins paste the GitHub token again."""
    s = os.environ.get("WA_SECRET") or os.environ.get("CRM_TOKEN", "")
    if not s.strip(): sys.exit("CRM_TOKEN is not set")
    return hashlib.sha256(("gems-wa:" + s.strip()).encode()).hexdigest()


def _aes(): return hashlib.sha256(("wa-state:" + seed()).encode()).digest()


def _ec():
    from cryptography.hazmat.primitives.asymmetric import ec
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    return ec.derive_private_key(int(hashlib.sha256(("wa-ec:" + seed()).encode()).hexdigest(), 16) % (n - 1) + 1, ec.SECP256R1())


def engine_pub():
    from cryptography.hazmat.primitives import serialization
    return b64e(_ec().public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))


def enc_state(obj):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    iv = secrets.token_bytes(12)
    return b64e(iv + AESGCM(_aes()).encrypt(iv, gzip.compress(json.dumps(obj, default=str, separators=(",", ":")).encode()), None))


def dec_state(s):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    raw = b64d(s)
    return json.loads(gzip.decompress(AESGCM(_aes()).decrypt(raw[:12], raw[12:], None)))


def _oaep():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def seal(obj, keys):
    """{"k": {login id: RSA-OAEP(key)}, "c": iv + AES-GCM(JSON)}, the same box the hub pages open."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    k, iv = secrets.token_bytes(32), secrets.token_bytes(12)
    return {"k": {u: b64e(serialization.load_der_public_key(b64d(p)).encrypt(k, _oaep())) for u, p in keys.items()},
            "c": b64e(iv + AESGCM(k).encrypt(iv, gzip.compress(json.dumps(obj, default=str, separators=(",", ":")).encode()), None)), "z": 1}


def open_cmd(data):
    """A change from the page: {"e": its one-time P-256 key, "c": iv + AES-GCM(JSON)} with key SHA-256(ECDH(engine, e))."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    box = json.loads(data)
    eph = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b64d(box["e"]))
    k = hashlib.sha256(_ec().exchange(ec.ECDH(), eph)).digest()
    c = b64d(box["c"])
    return json.loads(AESGCM(k).decrypt(c[:12], c[12:], None))


def login_sig(uid): return hmac.new(seed().encode(), ("wa-login:" + uid).encode(), hashlib.sha256).hexdigest()[:40]


# ---------------- CRM ----------------
def crm(method, path, body=None, params=None):
    tok = os.environ.get("CRM_TOKEN", "").strip()
    if not tok: sys.exit("CRM_TOKEN is not set")
    url = BASE + path + ("?" + urllib.parse.urlencode(params) if params else "")
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "token " + tok.replace("token ", ""), "Content-Type": "application/json", "Accept": "application/json"})
    for i in range(3):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            msg = e.read()[:400].decode("utf-8", "ignore")
            if e.code >= 500 and i < 2: time.sleep(5); continue
            raise RuntimeError("CRM %s %s" % (e.code, re.sub(r"<[^>]+>", "", msg)[:200]))
        except urllib.error.URLError:
            if i < 2: time.sleep(5); continue
            raise


def crm_list(doctype, fields, filters, order="modified asc", limit=0):
    out, start, page = [], 0, 2000
    while True:
        r = crm("GET", "/api/resource/" + urllib.parse.quote(doctype), params={"fields": json.dumps(fields), "filters": json.dumps(filters),
                "order_by": order, "limit_start": start, "limit_page_length": page if not limit else limit})
        d = r.get("data") or []
        out += d
        if limit or len(d) < page: return out
        start += page


def crm_insert(doc):
    return crm("POST", "/api/resource/" + urllib.parse.quote(doc["doctype"]), doc)["data"]


# ---------------- state ----------------
def push_branch(branch, files, msg):
    """Force-push a one-commit branch with these files (the state and the data are replaced each run)."""
    if os.environ.get("WA_LOCAL"):
        for n, c in files.items(): open(os.path.join(tempfile.gettempdir(), branch + "-" + n), "w").write(c)
        return
    d = tempfile.mkdtemp()
    for n, c in files.items(): open(os.path.join(d, n), "w").write(c)
    g = lambda *a: subprocess.run(["git", *a], cwd=d, check=True, capture_output=True)
    g("init", "-q", "-b", branch); g("add", "-A")
    g("-c", "user.name=wa-engine", "-c", "user.email=wa-engine@users.noreply.github.com", "commit", "-qm", msg)
    for i in range(4):
        if subprocess.run(["git", "push", "-q", "-f", _url(), branch], cwd=d, capture_output=True).returncode == 0: return
        time.sleep(3 * (i + 1))
    sys.exit("could not push " + branch)


def _url(): return "https://x-access-token:%s@github.com/%s.git" % (os.environ["GITHUB_TOKEN"], REPO)


def _fetch_state():
    """(state dict or None, sha) read straight from git (raw.githubusercontent.com can be minutes old)."""
    if os.environ.get("WA_LOCAL"):
        p = os.path.join(tempfile.gettempdir(), "wa-state-state.json")
        return (dec_state(json.loads(open(p).read())["s"]) if os.path.exists(p) else None), "local"
    d = tempfile.mkdtemp()
    subprocess.run(["git", "init", "-q"], cwd=d, check=True)
    if subprocess.run(["git", "fetch", "-q", "--depth", "1", _url(), "wa-state"], cwd=d, capture_output=True).returncode != 0: return None, ""
    sha = subprocess.run(["git", "rev-parse", "FETCH_HEAD"], cwd=d, capture_output=True, text=True).stdout.strip()
    raw = subprocess.run(["git", "show", "FETCH_HEAD:state.json"], cwd=d, capture_output=True, text=True).stdout
    return dec_state(json.loads(raw)["s"]), sha


def _defaults(st):
    st = st or {}
    st.setdefault("settings", {})
    for k, v in DEFAULT_SETTINGS.items(): st["settings"].setdefault(k, v)
    for k in ("journeys", "runs", "blasts", "optouts", "leads", "msgs", "deals", "done", "sync", "usage", "leadgen", "lg_leads", "lg_sent"): st.setdefault(k, {})
    st.setdefault("calls", [])
    return st


_BASE = {}


def load_state():
    st, sha = _fetch_state()
    st = _defaults(st)
    _BASE["st"], _BASE["sha"] = json.loads(json.dumps(st, default=str)), sha
    return st


def merge(base, mine, fresh):
    """Another job saved while this one ran: keep its changes, put ours on top (entry by entry inside each table)."""
    out = fresh
    for k in set(mine) | set(base):
        b, m = base.get(k), mine.get(k)
        if json.dumps(b, sort_keys=True, default=str) == json.dumps(m, sort_keys=True, default=str): continue
        if isinstance(m, dict) and isinstance(b, dict) and isinstance(out.get(k), dict):
            for i in set(m) | set(b):
                if json.dumps(b.get(i), sort_keys=True, default=str) != json.dumps(m.get(i), sort_keys=True, default=str):
                    if i in m: out[k][i] = m[i]
                    else: out[k].pop(i, None)
        else:
            out[k] = m
    return out


def save_state(st):
    if os.environ.get("WA_LOCAL"):
        open(os.path.join(tempfile.gettempdir(), "wa-state-state.json"), "w").write(json.dumps({"s": enc_state(st), "at": fmt(now())})); return st
    for i in range(5):
        d = tempfile.mkdtemp()
        open(os.path.join(d, "state.json"), "w").write(json.dumps({"s": enc_state(st), "at": fmt(now())}))
        g = lambda *a: subprocess.run(["git", *a], cwd=d, capture_output=True)
        g("init", "-q", "-b", "wa-state"); g("add", "-A")
        g("-c", "user.name=wa-engine", "-c", "user.email=wa-engine@users.noreply.github.com", "commit", "-qm", "state")
        lease = "--force-with-lease=wa-state:" + _BASE["sha"] if _BASE["sha"] else "--force-with-lease=wa-state:"
        if g("push", "-q", lease, _url(), "wa-state").returncode == 0: return st
        fresh, sha = _fetch_state()
        st = merge(_BASE["st"], st, _defaults(fresh))
        _BASE["st"], _BASE["sha"] = json.loads(json.dumps(st, default=str)), sha
        say("state changed meanwhile: merged")
    sys.exit("could not save state")


# ---------------- sync from CRM (incremental: only what changed since the last run) ----------------
def sync(st):
    t0, sy = now(), st["sync"]
    first = not sy.get("leads")
    lf = ["name", "lead_name", "mobile_no", "territory", "status", "source", "creation", "modified", "converted", "lead_owner"]
    rows = crm_list("CRM Lead", lf, [["modified", ">=", sy.get("leads") or "2000-01-01"]])
    for r in rows:
        old = st["leads"].get(r["name"])
        st["leads"][r["name"]] = [r["lead_name"] or "", ten(r["mobile_no"]), r["territory"] or "", r["status"] or "", r["source"] or "",
                                  r["creation"][:19], r["modified"][:19], 1 if r.get("converted") else 0, r.get("lead_owner") or "",
                                  (old[9] if old and old[3] == r["status"] else (fmt(t0) if old else r["modified"][:19]))]   # [9] = status since
    sy["leads"] = fmt(t0 - timedelta(minutes=2))
    since = sy.get("msgs") or fmt(t0 - timedelta(days=90))
    mf = ["name", "type", "status", "to", "from", "message", "template", "creation", "modified", "reference_doctype", "reference_name",
          "bulk_message_reference", "owner", "content_type", "flow_response"]
    msgs = crm_list("WhatsApp Message", mf, [["modified", ">=", since]])
    for m in msgs:
        st["msgs"][m["name"]] = {k: m.get(k) for k in mf if k not in ("name", "modified")}
    cut = fmt(t0 - timedelta(days=90))
    st["msgs"] = {k: v for k, v in st["msgs"].items() if (v.get("creation") or "") >= cut}
    sy["msgs"] = fmt(t0 - timedelta(minutes=2))
    for d in crm_list("CRM Deal", ["name", "lead", "status", "modified"], [["modified", ">=", sy.get("deals") or "2000-01-01"]]):
        old = st["deals"].get(d["name"])
        st["deals"][d["name"]] = [d.get("lead") or "", d.get("status") or "", (old[2] if old and old[1] == d["status"] else (fmt(t0) if old else d["modified"][:19]))]
    sy["deals"] = fmt(t0 - timedelta(minutes=2))
    cs = sy.get("calls") or fmt(t0 - timedelta(days=14))
    calls = crm_list("CRM Call Log", ["name", "to", "from", "type", "status", "duration", "creation"], [["creation", ">=", cs]], order="creation asc")
    known = {c[0] for c in st["calls"]}
    st["calls"] += [[c["name"], ten(c["to"]), c["type"], c["status"], int(c.get("duration") or 0), c["creation"][:19]] for c in calls if c["name"] not in known]
    cut14 = fmt(t0 - timedelta(days=14))
    st["calls"] = [c for c in st["calls"] if c[5] >= cut14]
    sy["calls"] = fmt(t0 - timedelta(minutes=2))
    st["templates"] = crm_list("WhatsApp Templates", ["name", "template_name", "actual_name", "category", "status", "language", "template", "header_type",
                               "header", "footer", "for_doctype", "field_names", "sample_values", "modified"], [], order="modified desc")
    say("sync: %d leads, %d messages, %d calls changed%s" % (len(rows), len(msgs), len(calls), " (first full read)" if first else ""))


def template_buttons(st):
    """Buttons of each template (child table; read through each template doc, only for templates not seen before or changed)."""
    cache = st.setdefault("tbtn", {})
    for t in st.get("templates", []):
        c = cache.get(t["name"])
        if c and c.get("m") == t["modified"]: continue
        try:
            d = crm("GET", "/api/resource/WhatsApp%20Templates/" + urllib.parse.quote(t["name"]))["data"]
            cache[t["name"]] = {"m": t["modified"], "b": [{"button_type": b.get("button_type"), "button_label": b.get("button_label")} for b in d.get("buttons") or []]}
        except Exception:
            cache[t["name"]] = {"m": t["modified"], "b": []}


# ---------------- helpers over the synced data ----------------
def lead(st, name):
    l = st["leads"].get(name)
    if not l: return None
    return {"name": name, "lead_name": l[0], "phone": l[1], "territory": l[2], "status": l[3], "source": l[4], "creation": l[5],
            "modified": l[6], "converted": l[7], "lead_owner": l[8], "status_since": l[9]}


def lead_by_phone(st):
    m = {}
    for n, l in sorted(st["leads"].items(), key=lambda x: x[1][5]):
        if l[1]: m[l[1]] = n   # newest lead wins
    return m


def msg_phone(m): return ten(m.get("to") if m.get("type") == "Outgoing" else m.get("from"))


def tpl_status(st, name):
    t = next((x for x in st.get("templates", []) if x["name"] == name), None)
    return t and t.get("status"), t and t.get("for_doctype")


def audience(st, a, viewer=None):
    terrs = set(a.get("campuses") or [])
    if viewer and not viewer["all"]: terrs = (terrs & set(viewer["terrs"])) or set(viewer["terrs"])
    sts, skip, srcs = set(a.get("statuses") or []), set(a.get("skip_sources") or []), set(a.get("sources") or [])
    cf, ct = a.get("created_from") or "", a.get("created_to") or ""
    opt, seen, out = set(st["optouts"]), set(), []
    for n, l in sorted(st["leads"].items(), key=lambda x: x[1][5], reverse=True):
        ph = l[1]
        if len(ph) != 10 or ph in seen or ph in opt: continue
        if terrs and l[2] not in terrs: continue
        if sts and l[3] not in sts: continue
        if not sts and l[3] in ("Lost", "Junk"): continue
        if srcs and l[4] not in srcs: continue
        if skip and l[4] in skip: continue
        if cf and l[5][:7] < cf[:7]: continue
        if ct and l[5][:7] > ct[:7]: continue
        seen.add(ph); out.append([n, ph, l[2]])
    return out


# ---------------- sending (CRM inserts a WhatsApp Message; its WhatsApp app sends it to Meta) ----------------
def tpl_has_vars(st, tpl):
    t = next((x for x in st.get("templates", []) if x["name"] == tpl), {})
    return bool(re.search(r"\{\{\d+\}\}", (t.get("template") or "") + (t.get("header") or "")) or (t.get("field_names") or "").strip())


def send_template(st, tpl, lead_name, phone, ref):
    status, fd = tpl_status(st, tpl)
    if status != "APPROVED": return "template not approved"
    if not lead_name:   # a new number from an uploaded list: only templates with no details to fill
        if tpl_has_vars(st, tpl): return "number not in CRM and template needs lead details"
        crm_insert({"doctype": "WhatsApp Message", "type": "Outgoing", "to": "91" + phone, "message_type": "Template", "use_template": 1,
                    "template": tpl, "content_type": "text", "whatsapp_account": ACC, "bulk_message_reference": ref})
        return ""
    fd = fd or "CRM Lead"
    rn = lead_name
    if fd == "CRM Deal":
        rn = next((k for k, d in st["deals"].items() if d[0] == lead_name), None)
        if not rn: return "no deal for this template"
    crm_insert({"doctype": "WhatsApp Message", "type": "Outgoing", "to": "91" + phone, "message_type": "Template", "use_template": 1,
                "template": tpl, "content_type": "text", "whatsapp_account": ACC, "reference_doctype": fd, "reference_name": rn,
                "bulk_message_reference": ref})
    return ""


def in_window(st, t):
    s = st["settings"]
    return int(s["send_start"]) <= t.hour < int(s["send_end"])


# ---------------- journeys ----------------
def node_at(steps, ptr):
    p = str(ptr).split(".")
    try:
        cur = steps[int(p[0])]
        return (cur.get(p[1]) or [])[int(p[2])] if len(p) == 3 else cur
    except (IndexError, ValueError, TypeError, AttributeError):
        return None


def next_ptr(steps, ptr):
    p = str(ptr).split(".")
    if len(p) == 3 and int(p[2]) + 1 < len(steps[int(p[0])].get(p[1]) or []):
        return "%s.%s.%d" % (p[0], p[1], int(p[2]) + 1)
    return str(int(p[0]) + 1)


def replied_since(st, phone, since):
    return any(m["type"] == "Incoming" and msg_phone(m) == phone and (m.get("creation") or "") >= since for m in st["msgs"].values())


def journey_sends_today(st, phone, day):
    return sum(1 for m in st["msgs"].values() if m["type"] == "Outgoing" and (m.get("bulk_message_reference") or "").startswith("waj:")
               and msg_phone(m) == phone and (m.get("creation") or "") >= day)


def add_log(run, t, text): run["log"] = ((run.get("log") or "") + "\n" + t.strftime("%d-%m %H:%M") + " " + text)[-2000:]


def candidates(st, j, frm, t):
    trig, v = j["trigger"], j.get("trigger_value") or ""
    L = st["leads"]
    if trig == "lead_created":
        return [n for n, l in L.items() if frm <= l[5] < fmt(t)]
    if trig == "lead_status":
        return [n for n, l in L.items() if l[3] == v and frm <= l[9] < fmt(t)]
    if trig == "deal_status":
        return [d[0] for d in st["deals"].values() if d[1] == v and frm <= d[2] < fmt(t) and d[0]]
    if trig == "call_not_answered":
        need, by = int(v or 2), {}
        for c in st["calls"]:
            if c[2] == "Outgoing": by.setdefault(c[1], []).append(c)
        pl, out = lead_by_phone(st), []
        for ph, cs in by.items():
            miss = [c for c in cs if c[3] in ("No Answer", "Busy", "Failed")]
            if len(miss) >= need and not any(c[3] == "Completed" and c[4] > 0 for c in cs) and max(c[5] for c in miss) >= frm and pl.get(ph):
                out.append(pl[ph])
        return out
    if trig == "inactive_days":
        d = int(v or 30)
        lo, hi = fmt(parse(frm) - timedelta(days=d)), fmt(t - timedelta(days=d))
        return [n for n, l in L.items() if l[3] in ("New", "Contacted") and lo <= l[6] < hi][:500]
    return []


def enrol(st, j, names, t):
    busy = {r["phone"] for r in st["runs"].values() if r["status"] in ("Active", "Paused")}
    done = {r["lead"] for r in st["runs"].values() if r["journey"] == j["id"]}
    terrs, skip, n = set(j.get("campuses") or []), set(j.get("skip_sources") or []), 0
    for name in names:
        l = lead(st, name)
        if not l or len(l["phone"]) != 10 or l["phone"] in busy or l["phone"] in st["optouts"] or name in done: continue
        if (terrs and l["territory"] not in terrs) or (skip and l["source"] in skip) or l["status"] in ("Lost", "Junk"): continue
        rid = secrets.token_hex(6)
        st["runs"][rid] = {"id": rid, "journey": j["id"], "lead": name, "phone": l["phone"], "campus": l["territory"], "pointer": "0",
                           "status": "Active", "next_at": fmt(t), "started_at": fmt(t), "step_started": fmt(t), "log": ""}
        busy.add(l["phone"]); done.add(name); n += 1
    return n


def advance(st, run, j, t, budget):
    s, sent = st["settings"], 0
    steps = j["steps"]
    l = lead(st, run["lead"]) or {}
    if run["phone"] in st["optouts"]: run["status"] = "Exited"; add_log(run, t, "opted out"); return 0
    if l.get("status") in ("Lost", "Junk"): run["status"] = "Exited"; add_log(run, t, "lead " + l["status"]); return 0
    if j.get("goal_status") and l.get("status") == j["goal_status"]: run["status"] = "Goal"; add_log(run, t, "goal reached"); return 0
    for _ in range(12):
        if run["status"] != "Active": break
        n = node_at(steps, run["pointer"])
        if not n: run["status"] = "Done"; add_log(run, t, "finished"); break
        ty = n.get("type")
        if ty == "send":
            cap = int(s.get("daily_cap") or 0)
            if cap and journey_sends_today(st, run["phone"], t.strftime("%Y-%m-%d")) >= cap:
                run["next_at"] = (t + timedelta(days=1)).strftime("%Y-%m-%d") + " %02d:05:00" % int(s["send_start"]); add_log(run, t, "daily limit, tomorrow"); break
            if sent >= budget: run["next_at"] = fmt(t); break
            try: err = send_template(st, n.get("template"), run["lead"], run["phone"], "waj:%s:%s" % (j["id"], run["id"]))
            except Exception as e: err = str(e)[:140]
            if err: run["status"] = "Failed"; add_log(run, t, "send failed: " + err); break
            sent += 1; add_log(run, t, "sent " + str(n.get("template")))
            run["pointer"] = next_ptr(steps, run["pointer"]); run["step_started"] = fmt(t)
        elif ty == "wait":
            mins = int(n.get("amount") or 1) * {"days": 1440, "hours": 60}.get(n.get("unit"), 1)
            until = parse(run["step_started"]) + timedelta(minutes=mins)
            if (n.get("until_reply") and replied_since(st, run["phone"], run["step_started"])) or until <= t:
                run["pointer"] = next_ptr(steps, run["pointer"]); run["step_started"] = fmt(t); continue
            run["next_at"] = fmt(min(until, t + timedelta(minutes=10)) if n.get("until_reply") else until); break
        elif ty == "cond":
            vals = [x.strip() for x in str(n.get("value") or "").split(",") if x.strip()]
            ck = n.get("check")
            ok = (l.get("status") in vals) if ck == "status_in" else \
                any(d[0] == run["lead"] and d[1] in vals for d in st["deals"].values()) if ck == "deal_status_in" else \
                replied_since(st, run["phone"], run["started_at"])
            br = "yes" if ok else "no"
            add_log(run, t, "check %s: %s" % (ck, br))
            base = run["pointer"].split(".")[0]
            run["pointer"] = base + "." + br + ".0" if n.get(br) else next_ptr(steps, base)
            run["step_started"] = fmt(t)
        elif ty == "task":
            crm_insert({"doctype": "CRM Task", "title": n.get("title") or "Follow up WhatsApp journey", "reference_doctype": "CRM Lead",
                        "reference_docname": run["lead"], "assigned_to": l.get("lead_owner") or None, "status": "Todo", "priority": "Medium", "due_date": fmt(t)})
            add_log(run, t, "task created"); run["pointer"] = next_ptr(steps, run["pointer"])
        elif ty == "status":
            if n.get("value"): crm("PUT", "/api/resource/CRM%20Lead/" + urllib.parse.quote(run["lead"]), {"status": n["value"]})
            add_log(run, t, "status " + str(n.get("value"))); run["pointer"] = next_ptr(steps, run["pointer"])
        elif ty == "note":
            crm_insert({"doctype": "FCRM Note", "title": "WhatsApp journey", "content": n.get("text") or "", "reference_doctype": "CRM Lead", "reference_docname": run["lead"]})
            add_log(run, t, "note added"); run["pointer"] = next_ptr(steps, run["pointer"])
        elif ty == "handoff": run["status"] = "Paused"; add_log(run, t, "handed to counsellor"); break
        elif ty == "exit": run["status"] = "Done"; add_log(run, t, "exit step"); break
        else: run["pointer"] = next_ptr(steps, run["pointer"])
    return sent


def engine(st):
    s, t = st["settings"], now()
    if not s.get("master_switch"):
        st["engine_log"] = t.strftime("%d-%m %H:%M") + " master switch off: nothing sent"; return
    if not in_window(st, t):
        st["engine_log"] = t.strftime("%d-%m %H:%M") + " outside sending hours"; return
    budget, sent = int(s.get("per_run") or 150), 0
    since = st["sync"].get("optout_scan") or fmt(t - timedelta(days=1))
    pl = lead_by_phone(st)
    for m in st["msgs"].values():
        if m["type"] == "Incoming" and (m.get("creation") or "") >= since and (m.get("message") or "").strip().upper() in STOP_WORDS:
            ph = msg_phone(m)
            if ph and ph not in st["optouts"]: st["optouts"][ph] = {"lead": pl.get(ph), "reason": "Replied STOP", "at": fmt(t)}
            for r in st["runs"].values():
                if r["phone"] == ph and r["status"] in ("Active", "Paused"): r["status"] = "Exited"; add_log(r, t, "replied STOP")
    st["sync"]["optout_scan"] = fmt(t)
    on = {k: j for k, j in st["journeys"].items() if j.get("enabled")}
    for j in on.values():
        frm = j.get("last_enrol") or fmt(t)
        n = enrol(st, j, candidates(st, j, frm, t), t)
        j["last_enrol"] = fmt(t)
        if n: LOG.append("journey +%d" % n)
    due = sorted([r for r in st["runs"].values() if r["status"] == "Active" and r["journey"] in on and r["next_at"] <= fmt(t)], key=lambda r: r["next_at"])
    for r in due:
        if sent >= budget: break
        sent += advance(st, r, on[r["journey"]], t, budget - sent)
    for b in sorted([b for b in st["blasts"].values() if b["status"] in ("Scheduled", "Sending")], key=lambda b: b["created"]):
        if sent >= budget: break
        if b.get("scheduled_at") and b["scheduled_at"] > fmt(t): continue
        if tpl_status(st, b["template"])[0] != "APPROVED": b["status"] = "Cancelled"; LOG.append("broadcast cancelled: template not approved"); continue
        b["status"] = "Sending"
        done = set(b.get("done") or [])
        todo = [r for r in b["recipients"] if r[1] not in done and r[1] not in st["optouts"]]
        ok = bad = 0
        for r in todo[: budget - sent]:
            try: err = send_template(st, b["template"], r[0], r[1], "wab:" + b["id"])
            except Exception as e: err = str(e)[:100]
            done.add(r[1])
            if err: bad += 1
            else: ok += 1
        sent += ok
        b["done"], b["sent"], b["failed"] = sorted(done), b.get("sent", 0) + ok, b.get("failed", 0) + bad
        if len(todo) <= ok + bad: b["status"] = "Done"
        LOG.append("broadcast sent %d" % ok)
    st["engine_log"] = t.strftime("%d-%m %H:%M") + " sent %d; %s" % (sent, "; ".join(LOG))
    say("engine: sent", sent)


# ---------------- who can see what ----------------
_LC = {}


def person_of(email):   # same hash as the hub's counsellor logins (logins.py person_id)
    return hashlib.sha256(("gems-productivity:person:" + str(email or "").split("@")[0].strip().lower()).encode()).hexdigest()[:16] if email else ""


def logins_cache():
    if "v" not in _LC: _LC["v"] = logins()
    return _LC["v"]


def logins():
    f = os.environ.get("WA_LOGINS_FILE")   # local tests only
    L = json.loads(open(f).read() if f else urllib.request.urlopen(LOGINS_URL + "?t=" + str(int(time.time())), timeout=60).read())
    out = {}
    for u, e in L.items():
        c = e.get("campuses")
        if not e.get("pub") or e.get("service"): continue
        if c == "counsellor":
            if not e.get("person"): continue
            v = {"role": "counsellor", "all": False, "terrs": [], "person": e["person"]}   # sees only chats of leads they own
        elif e.get("admin"): v = {"role": "admin", "all": True, "terrs": []}
        elif c == "all" or (c == "central" and e.get("manager")): v = {"role": "all", "all": True, "terrs": []}
        elif isinstance(c, list) and c: v = {"role": "campus", "all": False, "terrs": sorted(c)}
        else: continue
        v["pub"] = e["pub"]
        out[u] = v
    # marketing agency logins (marketing audit site): Lead gen tab only, their own campuses only
    f2 = os.environ.get("WA_AUDIT_LOGINS_FILE")
    try: A = json.loads(open(f2).read() if f2 else urllib.request.urlopen(AUDIT_LOGINS_URL + "?t=" + str(int(time.time())), timeout=60).read())
    except Exception: A = {}
    for u, e in A.items():
        c = e.get("campuses")
        if not e.get("pub") or e.get("hub") or e.get("admin") or e.get("service") or u in out: continue
        out[u] = {"role": "agency", "all": c == "all", "terrs": sorted(c) if isinstance(c, list) else [], "pub": e["pub"]}
    return out


# ---------------- page data ----------------
def views(st, who):
    """One view per scope: all campuses, and each school-login campus set."""
    t = now()
    rates = {"MARKETING": st["settings"]["cost_marketing"], "UTILITY": st["settings"]["cost_utility"], "AUTHENTICATION": st["settings"]["cost_utility"]}
    tcat = {x["name"]: x.get("category") for x in st.get("templates", [])}
    jt = {k: j["title"] for k, j in st["journeys"].items()}
    out = {}
    scopes = {"all": None}
    for u, v in who.items():
        if v["role"] == "campus": scopes["|".join(v["terrs"])] = v["terrs"]
    allterrs = sorted({l[2] for l in st["leads"].values() if l[2]})
    for key, terrs in scopes.items():
        ok = (lambda tr: True) if terrs is None else (lambda tr, T=set(terrs): tr in T)
        def m_terr(m):
            if m.get("reference_doctype") == "CRM Lead": l = st["leads"].get(m.get("reference_name")); return l[2] if l else ""
            if m.get("reference_doctype") == "CRM Deal":
                d = st["deals"].get(m.get("reference_name")); l = d and st["leads"].get(d[0]); return l[2] if l else ""
            n = pl.get(msg_phone(m)); return st["leads"][n][2] if n else ""
        pl = lead_by_phone(st)
        msgs = [dict(m, _t=m_terr(m)) for m in st["msgs"].values()]
        msgs = [m for m in msgs if terrs is None or ok(m["_t"])]
        ov = {}
        for days in (7, 30, 90):
            since = (t - timedelta(days=days - 1)).strftime("%Y-%m-%d")
            mm = [m for m in msgs if (m.get("creation") or "")[:10] >= since]
            by, daily, cats, top, camp = {}, {}, {}, {}, {}
            for m in mm:
                st_ = m.get("status") or ""
                by[(m["type"], st_)] = by.get((m["type"], st_), 0) + 1
                d = daily.setdefault(m["creation"][:10], {"d": m["creation"][:10], "sent": 0, "dlv": 0, "rd": 0, "fl": 0, "inc": 0})
                c = camp.setdefault(m["_t"] or "Not linked", {"t": m["_t"] or "Not linked", "sent": 0, "inc": 0})
                if m["type"] == "Incoming": d["inc"] += 1; c["inc"] += 1; continue
                d["sent"] += 1; c["sent"] += 1
                d["dlv"] += st_ in ("delivered", "read"); d["rd"] += st_ == "read"; d["fl"] += st_ == "failed"
                if st_ != "failed":
                    k = tcat.get(m.get("template")) or "SERVICE"; cats[k] = cats.get(k, 0) + 1
                if m.get("template"):
                    x = top.setdefault(m["template"], {"template": m["template"], "sent": 0, "dlv": 0, "rd": 0, "fl": 0})
                    x["sent"] += 1; x["dlv"] += st_ in ("delivered", "read"); x["rd"] += st_ == "read"; x["fl"] += st_ == "failed"
            ov[days] = {"by": [{"type": a, "status": b, "n": n} for (a, b), n in by.items()], "daily": sorted(daily.values(), key=lambda x: x["d"]),
                        "cats": [{"cat": k, "n": n} for k, n in cats.items()], "top": sorted(top.values(), key=lambda x: -x["sent"])[:10],
                        "camp": sorted(camp.values(), key=lambda x: -x["sent"])}
        runs = [r for r in st["runs"].values() if terrs is None or ok(r["campus"])]
        rstat = {}
        for r in runs: rstat[r["status"]] = rstat.get(r["status"], 0) + 1
        # templates with usage
        use = {}
        for m in msgs:
            if m["type"] == "Outgoing" and m.get("template"):
                u = use.setdefault(m["template"], {"sent": 0, "dlv": 0, "rd": 0, "last": ""})
                u["sent"] += 1; u["dlv"] += m.get("status") in ("delivered", "read"); u["rd"] += m.get("status") == "read"; u["last"] = max(u["last"], m["creation"])
        tpls = []
        for x in st.get("templates", []):
            u = use.get(x["name"], {})
            tpls.append(dict(x, sent=u.get("sent", 0), dlv=u.get("dlv", 0), rd=u.get("rd", 0), last_sent=u.get("last") or None,
                             buttons=(st.get("tbtn", {}).get(x["name"]) or {}).get("b", [])))
        # journeys
        jm = {}
        for m in msgs:
            ref = m.get("bulk_message_reference") or ""
            if m["type"] == "Outgoing" and ref.startswith("waj:"):
                x = jm.setdefault(ref.split(":")[1], {"sent": 0, "rd": 0}); x["sent"] += 1; x["rd"] += m.get("status") == "read"
        js = []
        for j in st["journeys"].values():
            if terrs is not None and j.get("campuses") and not (set(j["campuses"]) & set(terrs)): continue
            rr = [r for r in runs if r["journey"] == j["id"]]
            rs = {}
            for r in rr: rs[r["status"]] = rs.get(r["status"], 0) + 1
            js.append({"name": j["id"], "title": j["title"], "enabled": j.get("enabled", 0), "trigger": j["trigger"], "trigger_value": j.get("trigger_value", ""),
                       "campuses": json.dumps(j.get("campuses") or []), "skip_sources": json.dumps(j.get("skip_sources") or []), "goal_status": j.get("goal_status", ""),
                       "steps": json.dumps(j["steps"]), "notes": j.get("notes", ""), "edited_by": j.get("edited_by", ""), "modified": j.get("modified", ""),
                       "runs": rs, "msgs": jm.get(j["id"], {}), "replied": sum(1 for r in rr if replied_since(st, r["phone"], r["started_at"]))})
        js.sort(key=lambda x: x["modified"], reverse=True)
        jruns = {}
        for r in sorted(runs, key=lambda r: r["step_started"], reverse=True):
            lst = jruns.setdefault(r["journey"], [])
            if len(lst) < 300:
                l = lead(st, r["lead"]) or {}
                lst.append(dict({k: r[k] for k in ("lead", "phone", "campus", "pointer", "status", "next_at", "started_at", "log")}, lead_name=l.get("lead_name")))
        # broadcasts
        bl = []
        for b in st["blasts"].values():
            if terrs is not None and (not b.get("campuses") or not set(b["campuses"]) <= set(terrs)): continue
            ref = "wab:" + b["id"]
            mm = [m for m in st["msgs"].values() if m.get("bulk_message_reference") == ref]
            bl.append({k: b.get(k) for k in ("title", "template", "status", "scheduled_at", "total", "created_by_login", "created", "source", "new_numbers", "note", "by")} |
                      {"name": b["id"], "live": {"n": len(mm), "dlv": sum(m.get("status") in ("delivered", "read") for m in mm),
                                                  "rd": sum(m.get("status") == "read" for m in mm), "fl": sum(m.get("status") == "failed" for m in mm)}})
        bl.sort(key=lambda b: b["created"], reverse=True)
        # inbox: conversations of the last 30 days
        since30 = fmt(t - timedelta(days=30))
        conv = {}
        for m in sorted(msgs, key=lambda m: m.get("creation") or ""):
            ph = msg_phone(m)
            if not ph or (m.get("creation") or "") < since30: continue
            conv.setdefault(ph, []).append(m)
        inbox, threads = [], {}
        for ph, mm in conv.items():
            ln = pl.get(ph)
            l = lead(st, ln) if ln else None
            ins = [m["creation"] for m in mm if m["type"] == "Incoming"]
            if not ins: continue   # broadcast-only numbers are under Contacts
            pr = [r for r in runs if r["phone"] == ph]
            info = {"lead_name": l["lead_name"], "territory": l["territory"]} if l else None
            last = mm[-1]
            unread = 0
            for m in reversed(mm):
                if m["type"] != "Incoming": break
                unread += 1
            inbox.append({"ph": ph, "last": last["creation"], "last_in": ins[-1] if ins else "", "info": info, "unread": unread,
                          "owner": person_of(l["lead_owner"]) if l else "",
                          "last_msg": {k: last.get(k) for k in ("type", "message", "template")},
                          "paused": int(any(r["status"] == "Paused" for r in pr)), "opted_out": int(ph in st["optouts"])})
            threads[ph] = {"msgs": [{k: m.get(k) for k in ("type", "message", "template", "creation", "status", "bulk_message_reference", "owner", "content_type")} for m in mm[-40:]],
                           "lead": {k: l[k] for k in ("name", "lead_name", "territory", "status", "lead_owner", "source")} if l else None,
                           "runs": [{"title": jt.get(r["journey"], ""), "status": r["status"]} for r in pr], "opted_out": int(ph in st["optouts"]),
                           "window_open": int(bool(ins) and ins[-1] >= fmt(t - timedelta(hours=24)))}
        inbox.sort(key=lambda c: c["last"], reverse=True)
        # contacts: leads with WhatsApp activity
        wa = {}
        for m in msgs:
            ph = msg_phone(m)
            if ph: x = wa.setdefault(ph, {"n": 0, "last": ""}); x["n"] += 1; x["last"] = max(x["last"], m["creation"])
        contacts = []
        for ph, x in sorted(wa.items(), key=lambda kv: kv[1]["last"], reverse=True)[:1500]:
            ln = pl.get(ph); l = lead(st, ln) if ln else None
            if not l: continue
            contacts.append({"name": l["name"], "lead_name": l["lead_name"], "phone10": ph, "territory": l["territory"], "status": l["status"],
                             "source": l["source"], "wa": x, "opted_out": int(ph in st["optouts"])})
        # audience counts for the broadcast form: [campus, status, source, created yyyy-mm] -> count (numbers stay private)
        agg = {}
        opt = set(st["optouts"])
        seen = set()
        for n, l in sorted(st["leads"].items(), key=lambda x: x[1][5], reverse=True):
            if len(l[1]) != 10 or l[1] in seen or l[1] in opt or (terrs is not None and not ok(l[2])): continue
            seen.add(l[1])
            k = (l[2], l[3], l[4], l[5][:7]); agg[k] = agg.get(k, 0) + 1
        out[key] = {"at": fmt(t), "settings": {k: st["settings"][k] for k in DEFAULT_SETTINGS}, "rates": rates,
                    "engine_log": st.get("engine_log", ""), "last_engine": st.get("last_engine"),
                    "territories": allterrs if terrs is None else terrs, "statuses": ["New", "Contacted", "Visit Scheduled", "Visit Done", "Lost", "Junk"],
                    "deal_statuses": sorted({d[1] for d in st["deals"].values() if d[1]}), "sources": sorted({l[4] for l in st["leads"].values() if l[4]}),
                    "overview": ov, "runs_by_status": [{"status": k, "n": n} for k, n in rstat.items()], "meta": st.get("meta", {}),
                    "templates": tpls, "journeys": js, "journey_runs": jruns, "blasts": bl, "inbox": inbox, "threads": threads, "contacts": contacts,
                    "audience": [[a, b, c, d, n] for (a, b, c, d), n in agg.items()], "optouts": len(st["optouts"]), "done": st["done"]}
    # counsellor logins: only the chats of leads they own, nothing else
    base = out["all"]
    for p in sorted({v["person"] for v in who.values() if v["role"] == "counsellor"}):
        inbox = [c for c in base["inbox"] if c.get("owner") == p]
        out["own:" + p] = {"at": base["at"], "settings": base["settings"], "rates": base["rates"], "territories": [], "statuses": base["statuses"],
                           "deal_statuses": [], "sources": [], "overview": {}, "runs_by_status": [], "meta": {}, "templates": [], "journeys": [],
                           "journey_runs": {}, "blasts": [], "inbox": inbox, "threads": {c["ph"]: base["threads"][c["ph"]] for c in inbox},
                           "contacts": [], "audience": [], "optouts": 0, "done": base["done"], "own": 1}
    return out


def meta_info(st):
    tok = os.environ.get("META_WA_TOKEN", "").strip()
    if not tok: st["meta"] = {"error": "add META_WA_TOKEN to show number quality"}; return
    try:
        r = urllib.request.urlopen(urllib.request.Request("https://graph.facebook.com/v23.0/%s?fields=display_phone_number,verified_name,quality_rating,messaging_limit_tier,name_status,throughput" % PHONE_ID,
                                                          headers={"Authorization": "Bearer " + tok}), timeout=30)
        p = json.loads(r.read())
        st["meta"] = {"phone": p.get("display_phone_number"), "name": p.get("verified_name"), "quality": p.get("quality_rating"),
                      "tier": p.get("messaging_limit_tier"), "name_status": p.get("name_status"), "throughput": (p.get("throughput") or {}).get("level")}
    except Exception as e:
        st["meta"] = {"error": "Meta did not answer (%s)" % type(e).__name__}


def publish(st):
    who = logins_cache()
    V = views(st, who)
    boxes = []
    for key, view in V.items():
        if key == "all":
            ks = {u: v["pub"] for u, v in who.items() if v["role"] in ("admin", "all")}
            adm = {u: v["pub"] for u, v in who.items() if v["role"] == "admin"}
            boxes.append(seal(view, ks))
            cut = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=60)).strftime("%Y-%m-%dT")
            pname = {person_of(l[8]): l[8].split("@")[0] for l in st["leads"].values() if l[8]}
            boxes.append(seal({"access": [{"login": u[:16], "role": v["role"], "campuses": v["terrs"], "who": pname.get(v.get("person"), "") if v["role"] == "counsellor" else ""}
                                          for u, v in who.items()], "pat_set": bool(st.get("pat")),
                               "leadgen": lg_view(st, None),
                               "usage": sorted([v for v in st.get("usage", {}).values() if v["at"] >= cut], key=lambda v: v["at"], reverse=True)}, adm))
        elif key.startswith("own:"):
            ks = {u: v["pub"] for u, v in who.items() if v["role"] == "counsellor" and v["person"] == key[4:]}
            boxes.append(seal(view, ks))
        else:
            ks = {u: v["pub"] for u, v in who.items() if v["role"] == "campus" and "|".join(v["terrs"]) == key}
            boxes.append(seal(view, ks))
    # agencies: lead gen only, one box per campus set
    for key in sorted({"all" if v["all"] else "|".join(v["terrs"]) for v in who.values() if v["role"] == "agency"}):
        ks = {u: v["pub"] for u, v in who.items() if v["role"] == "agency" and ("all" if v["all"] else "|".join(v["terrs"])) == key}
        boxes.append(seal({"inbox": [], "lg_only": 1, "settings": {k: st["settings"][k] for k in DEFAULT_SETTINGS}, "rates": {}, "territories": sorted({l[2] for l in st["leads"].values() if l[2]}) if key == "all" else key.split("|"), "statuses": [],
                           "leadgen": lg_view(st, None if key == "all" else key.split("|")), "done": st["done"], "at": fmt(now())}, ks))
    # the token that lets a login send clicks (a fine-grained GitHub token, Actions write on this repo only) + its login signature
    access = {}
    for u, v in who.items():
        if st.get("pat"): access[u] = seal({"pat": st["pat"], "sig": login_sig(u), "role": v["role"]}, {u: v["pub"]})
    data = {"at": fmt(now()), "engine": engine_pub(), "boxes": boxes, "access": access, "done": {k: {"ok": d["ok"]} for k, d in st["done"].items()}}
    push_branch("wa-data", {"data.json": json.dumps(data, separators=(",", ":"))}, "data")
    say("published %d views, %d logins" % (len(V), len(who)))


# ---------------- lead gen: WhatsApp Flows (forms inside WhatsApp) built on the page, answers to a Google Sheet ----------------
LG_MAX = {"short": 20, "long": 20, "list": 20, "one": 30, "many": 30, "date": 40}   # Meta's label limits per component
LG_TYPES = {"short": "TextInput", "long": "TextArea", "one": "RadioButtonsGroup", "many": "CheckboxGroup", "list": "Dropdown", "date": "DatePicker"}


def lg_slug(x): return re.sub(r"[^a-z0-9]+", "_", str(x or "").lower()).strip("_")[:30] or "q"


def lg_view(st, terrs):
    out = []
    for f in sorted(st["leadgen"].values(), key=lambda f: f["created"], reverse=True):
        if f.get("deleted") or (terrs is not None and f["campus"] not in terrs): continue
        leads = sorted([l for l in st["lg_leads"].values() if l["fid"] == f["id"]], key=lambda l: l["at"], reverse=True)
        sent = [x for x in st["lg_sent"].values() if x["fid"] == f["id"]]
        out.append({k: f.get(k) for k in ("id", "title", "campus", "code", "intro", "cta", "questions", "thanks", "status", "on", "by_name", "created", "modified", "error", "sources")}
                   | {"sheet_set": bool(f.get("sheet_url")), "sheet_error": f.get("sheet_error", ""), "sent": len(sent), "n": len(leads),
                      "today": sum(1 for l in leads if l["at"][:10] == fmt(now())[:10]), "leads": leads[:500]})
    return out


def lg_command(st, c, me, u, t):
    a = c["action"]
    def need(cond, msg):
        if not cond: raise ValueError(msg)
    def mine(campus): return me["role"] == "admin" or (me["role"] == "agency" and (me["all"] or campus in me["terrs"]))
    need(me["role"] in ("admin", "agency"), "Lead gen is for admin and agency logins")
    if a == "lg_save":
        f = c["flow"]; fid = f.get("id") or secrets.token_hex(4)
        old = st["leadgen"].get(fid)
        need(mine(f.get("campus")) and (not old or mine(old["campus"])), "Not your campus")
        qs = []
        for q in (f.get("questions") or [])[:12]:
            if not str(q.get("label") or "").strip(): continue
            need(q.get("type") in LG_TYPES, "Unknown question type")
            opts = [str(o).strip()[:30] for o in (q.get("options") or []) if str(o).strip()][:10]
            need(q["type"] in ("short", "long", "date") or len(opts) >= 2, "Give at least 2 choices for: " + q["label"])
            qs.append({"label": str(q["label"]).strip()[:LG_MAX[q["type"]]], "type": q["type"], "required": 1 if q.get("required") else 0, "options": opts})
        need(qs, "Add at least one question")
        live = old and old.get("status") == "Published"
        if live: need(json.dumps(qs) == json.dumps(old["questions"]), "This form is live on WhatsApp: its questions are fixed. Use Duplicate to change them.")
        code = old["code"] if old else (re.sub(r"[^A-Z0-9]", "", str(f.get("code") or "").upper())[:8] or "F" + fid[:4].upper())
        need(not any(x["code"] == code and x["id"] != fid and not x.get("deleted") for x in st["leadgen"].values()), "That code is taken: pick another")
        st["leadgen"][fid] = dict(old or {}, id=fid, title=str(f.get("title") or "Lead form")[:60], campus=f["campus"], code=code,
                                  intro=str(f.get("intro") or "")[:900] or "Thank you for your interest in GEMS. Tap below to share a few details and our admissions team will call you.",
                                  cta=str(f.get("cta") or "Share details")[:20], questions=qs, thanks=str(f.get("thanks") or "Thank you! Our admissions team will call you shortly.")[:80],
                                  sources=[lg_slug(x).upper()[:10] for x in (f.get("sources") or []) if str(x).strip()][:12],
                                  status=(old or {}).get("status", "Draft"), on=(old or {}).get("on", 0), by=(old or {}).get("by", u), by_name=(old or {}).get("by_name", c.get("name") or me["role"]),
                                  created=(old or {}).get("created", fmt(t)), modified=fmt(t))
        return True, fid
    f = st["leadgen"].get(c.get("id")); need(f and not f.get("deleted"), "Form not found"); need(mine(f["campus"]), "Not your campus")
    if a == "lg_delete":
        f["deleted"], f["on"] = 1, 0; return True, "Deleted"
    if a == "lg_sheet":
        url = str(c.get("url") or "").strip()
        if url: need(re.fullmatch(r"https://script\.google\.com/macros/s/[\w-]+/exec", url), "Paste the web app link that ends in /exec"); f["sheet_url"] = url; f["sheet_error"] = ""
        err = lg_push(f, {"time": fmt(t), "flow": f["title"], "campus": f["campus"], "phone": "TEST", "source": "TEST", "answers": {q["label"]: "test" for q in f["questions"]}})
        need(not err, "Saved, but the test row failed: " + err)
        return True, "Test row sent"
    if a == "lg_toggle":
        need(me["role"] == "admin", "Only admin logins can switch a form on")
        need(f.get("status") == "Published" or not c.get("on"), "Publish the form to WhatsApp first")
        f["on"] = 1 if c.get("on") else 0
        if f["on"]: f["on_at"] = fmt(t - timedelta(minutes=15))
        return True, "Saved"
    if a == "lg_publish":
        need(f.get("status") != "Published", "Already published")
        return lg_publish(st, f)
    return False, "Unknown action"


def lg_publish(st, f):
    """One CRM 'WhatsApp Flow' doc: the CRM's WhatsApp app builds the Flow JSON, creates it on Meta and publishes it."""
    screens, fields = [{"screen_id": "QUESTIONS", "screen_title": f["title"][:30], "terminal": 1, "layout_type": "SingleColumnLayout", "success_message": f["thanks"]}], []
    fields.append({"screen": "QUESTIONS", "field_name": "intro", "field_type": "TextSubheading", "label": "Tell us a little about your child", "enabled": 1})
    names = set()
    for q in f["questions"]:
        n = lg_slug(q["label"])
        while n in names: n += "_x"
        names.add(n); q["name"] = n
        fd = {"screen": "QUESTIONS", "field_name": n, "field_type": LG_TYPES[q["type"]], "label": q["label"], "required": q["required"], "enabled": 1}
        if q["options"]: fd["options"] = json.dumps([{"id": lg_slug(o) or str(i), "title": o} for i, o in enumerate(q["options"])])
        fields.append(fd)
    fields.append({"screen": "QUESTIONS", "field_name": "submit", "field_type": "Footer", "label": "Submit", "enabled": 1})
    name = "gems_lead_" + f["code"].lower() + "_" + secrets.token_hex(2)
    try:
        d = crm_insert({"doctype": "WhatsApp Flow", "flow_name": name, "whatsapp_account": ACC, "category": "LEAD_GENERATION", "flow_cta": f["cta"],
                        "description": f["title"], "data_api_version": "7.0", "screens": screens, "fields": fields})
        f["crm_flow"] = d["name"]
        for m in ("create_on_whatsapp", "publish_flow"):
            crm("POST", "/api/method/run_doc_method", {"dt": "WhatsApp Flow", "dn": d["name"], "method": m})
        f["status"], f["error"] = "Published", ""
        return True, "Published"
    except Exception as e:
        f["error"] = str(e)[:300]
        return False, "WhatsApp did not take the form: " + f["error"]


def lg_push(f, row):
    if not f.get("sheet_url"): return "no sheet"
    try:
        req = urllib.request.Request(f["sheet_url"], data=json.dumps(row).encode(), headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=40) as r: body = r.read(2000).decode("utf-8", "replace")
        return "" if '"ok"' in body or "ok" in body.lower()[:40] else "the sheet answered: " + re.sub(r"<[^>]+>", " ", body)[:120]
    except Exception as e:
        return str(e)[:160]


def lg_run(st):
    """Reply to parents who sent a form's code with the form; collect submitted forms; copy them to each form's Google Sheet."""
    t, sent = now(), 0
    pl = lead_by_phone(st)
    codes = {f["code"]: f for f in st["leadgen"].values() if f.get("on") and f.get("status") == "Published" and f.get("crm_flow") and not f.get("deleted")}
    if codes:
        rx = re.compile(r"\b(" + "|".join(map(re.escape, codes)) + r")(?:-([A-Z0-9_]{1,10}))?\b", re.I)
        for k, m in sorted(st["msgs"].items(), key=lambda kv: kv[1].get("creation") or ""):
            if m["type"] != "Incoming" or (m.get("content_type") or "text") != "text" or sent >= 100: continue
            hit = rx.search(str(m.get("message") or "").upper())
            if not hit: continue
            f = codes[hit.group(1).upper()]; ph = msg_phone(m)
            if not ph or (m.get("creation") or "") < f.get("on_at", "9") or (m.get("creation") or "") < fmt(t - timedelta(hours=23)) or ph in st["optouts"]: continue
            key = f["id"] + ":" + ph
            if key in st["lg_sent"] and st["lg_sent"][key]["at"] >= fmt(t - timedelta(hours=24)): continue
            tok = "lg-" + f["id"] + "-" + (hit.group(2) or "").upper() + "-" + secrets.token_hex(3)
            ln = pl.get(ph)
            try:
                crm_insert({"doctype": "WhatsApp Message", "type": "Outgoing", "to": "91" + ph, "content_type": "flow", "flow": f["crm_flow"], "flow_cta": f["cta"],
                            "flow_token": tok, "message": f["intro"], "whatsapp_account": ACC, "bulk_message_reference": "wal:" + f["id"],
                            "reference_doctype": "CRM Lead" if ln else None, "reference_name": ln})
                st["lg_sent"][key] = {"fid": f["id"], "at": fmt(t), "src": (hit.group(2) or "").upper(), "tok": tok}; sent += 1
            except Exception as e:
                say("lead form send failed"); f["error"] = str(e)[:200]
    # submitted forms
    bytok = {x["tok"]: x for x in st["lg_sent"].values() if x.get("tok")}
    got = 0
    for k, m in st["msgs"].items():
        if m["type"] != "Incoming" or m.get("content_type") != "flow" or k in st["lg_leads"]: continue
        try: ans = json.loads(m.get("flow_response") or "{}")
        except Exception: ans = {}
        tok = str(ans.pop("flow_token", "") or ""); ph = msg_phone(m)
        x = bytok.get(tok) or next((v for kk, v in st["lg_sent"].items() if kk.endswith(":" + ph)), None)
        f = x and st["leadgen"].get(x["fid"])
        if not f: continue
        labels = {q.get("name") or lg_slug(q["label"]): q["label"] for q in f["questions"]}
        opt = {(q.get("name") or lg_slug(q["label"])): {(lg_slug(o) or str(i)): o for i, o in enumerate(q["options"])} for q in f["questions"]}
        val = lambda a, v: opt.get(a, {}).get(str(v), str(v))
        nice = {labels.get(a, a): (", ".join(val(a, x) for x in v) if isinstance(v, list) else val(a, v)) for a, v in ans.items() if a not in ("intro", "submit")}
        st["lg_leads"][k] = {"fid": f["id"], "at": (m.get("creation") or fmt(t))[:19], "phone": ph, "campus": f["campus"], "source": x.get("src", ""),
                             "answers": nice, "lead": pl.get(ph) or "", "pushed": 0, "tries": 0}
        got += 1
    # copy to Google Sheets
    pushed = 0
    for k, l in st["lg_leads"].items():
        f = st["leadgen"].get(l["fid"])
        if l["pushed"] or not f or not f.get("sheet_url") or l["tries"] >= 6: continue
        err = lg_push(f, {"time": l["at"], "flow": f["title"], "campus": l["campus"], "phone": "+91" + l["phone"], "source": l["source"], "answers": l["answers"]})
        l["tries"] += 1
        if err: f["sheet_error"] = err
        else: l["pushed"] = 1; pushed += 1; f["sheet_error"] = ""
    if sent or got or pushed: say("lead gen: %d forms sent, %d answers, %d rows to sheets" % (sent, got, pushed))


# ---------------- clicks from the page ----------------
def command(st, c):
    who = logins_cache()
    u = str(c.get("u") or "")
    me = who.get(u)
    if not me or not hmac.compare_digest(str(c.get("sig") or ""), login_sig(u)):
        if c.get("action") == "set_pat" and me and me["role"] == "admin" and c.get("pat") and not st.get("pat"): pass   # first token: from an admin, who has it in hand
        else: return False, "This login can't make changes here"
    t, a = now(), c.get("action")
    edit = me["role"] in ("admin", "all")
    if me["role"] == "agency" and a not in ("usage", "lg_save", "lg_publish", "lg_sheet", "lg_delete"): return False, "This login can use Lead gen only"
    if me["role"] == "counsellor" and a not in ("usage", "reply", "pause", "optout"): return False, "Counsellor logins can use the Inbox only"
    if a.startswith("lg_"): return lg_command(st, c, me, u, t)
    def need(cond, msg):
        if not cond: raise ValueError(msg)
    if a == "usage":
        return True, "%d events" % log_events(st, u, c, c.get("ev") or [])
    if a == "set_pat":
        need(me["role"] == "admin", "Only admin logins can do this")
        st["pat"] = str(c["pat"]).strip(); return True, "Saved"
    if a == "settings":
        need(me["role"] == "admin", "Only admin logins can change settings")
        for k in ("master_switch", "send_start", "send_end", "daily_cap", "per_run"):
            if k in (c.get("set") or {}): st["settings"][k] = int(c["set"][k])
        return True, "Saved"
    if a == "journey_save":
        need(edit, "Ask an admin login to edit journeys")
        j = c["journey"]; jid = j.get("name") or secrets.token_hex(5)
        old = st["journeys"].get(jid, {})
        st["journeys"][jid] = {"id": jid, "title": str(j.get("title") or "Untitled")[:120], "enabled": old.get("enabled", 0), "trigger": j["trigger"],
                               "trigger_value": str(j.get("trigger_value") or ""), "campuses": list(j.get("campuses") or []), "skip_sources": list(j.get("skip_sources") or []),
                               "goal_status": j.get("goal_status") or "", "steps": list(j.get("steps") or []), "notes": j.get("notes") or "",
                               "edited_by": me["role"], "modified": fmt(t), "last_enrol": old.get("last_enrol")}
        return True, jid
    if a == "journey_toggle":
        need(edit, "Ask an admin login to switch journeys"); j = st["journeys"][c["name"]]
        j["enabled"] = 1 if c.get("on") else 0
        if j["enabled"]: j["last_enrol"] = fmt(t)   # from now on, no backfill
        return True, "Saved"
    if a == "journey_delete":
        need(edit, "Ask an admin login"); st["journeys"].pop(c["name"], None)
        for r in st["runs"].values():
            if r["journey"] == c["name"] and r["status"] in ("Active", "Paused"): r["status"] = "Exited"
        return True, "Deleted"
    if a == "journey_enrol":
        need(edit, "Ask an admin login"); j = st["journeys"][c["name"]]
        return True, str(enrol(st, j, [r[0] for r in audience(st, c.get("audience") or {}, me)], t))
    if a in ("blast_create", "blast_add"):
        need(me["role"] != "counsellor", "Counsellor logins can't send WhatsApp blasts")
        b = c["blast"]
        csv = b.get("numbers") is not None
        if csv:
            pl, opt, seen, rec = lead_by_phone(st), set(st["optouts"]), set(), []
            for x in b.get("numbers") or []:
                ph = ten(x)
                if len(ph) != 10 or ph in seen or ph in opt: continue
                seen.add(ph); ln = pl.get(ph); l = st["leads"].get(ln) if ln else None
                if l and not me["all"] and l[2] not in me["terrs"]: continue   # another campus's lead
                rec.append([ln or "", ph, l[2] if l else ""])
        else:
            rec = audience(st, b.get("audience") or {}, me)
        if a == "blast_add":
            bl = st["blasts"][b["name"]]
            need(bl["status"] == "Draft" and bl.get("by") == u, "Only the draft's creator can add numbers")
            have = {r[1] for r in bl["recipients"]}
            bl["recipients"] += [r for r in rec if r[1] not in have]; bl["total"] = len(bl["recipients"])
            bl["new_numbers"] = sum(1 for r in bl["recipients"] if not r[0])
            return True, str(bl["total"])
        need(rec, "No numbers match")
        need(tpl_status(st, b["template"])[0] == "APPROVED", "Template is not approved")
        bid = secrets.token_hex(5)
        st["blasts"][bid] = {"id": bid, "title": str(b.get("title") or "WhatsApp blast")[:120], "template": b["template"], "audience": b.get("audience"),
                             "source": "csv" if csv else "crm", "campuses": sorted({r[2] for r in rec if r[2]} | (set() if me["all"] else set(me["terrs"]))),
                             "recipients": rec, "total": len(rec), "new_numbers": sum(1 for r in rec if not r[0]), "scheduled_at": b.get("scheduled_at") or "",
                             "status": "Scheduled" if (b.get("confirm") and edit and not b.get("more")) else "Draft", "sent": 0, "failed": 0, "done": [], "by": u,
                             "created_by_login": c.get("name") or me["role"], "created": fmt(t)}
        if csv and tpl_has_vars(st, b["template"]) and st["blasts"][bid]["new_numbers"]:
            st["blasts"][bid]["note"] = "%d numbers are not in the CRM: this template needs lead details, so they will be skipped" % st["blasts"][bid]["new_numbers"]
        return True, bid + ":" + st["blasts"][bid]["status"]
    if a == "blast_status":
        need(me["role"] != "counsellor", "Counsellor logins can't change WhatsApp blasts")
        b = st["blasts"][c["name"]]
        if c["status"] == "Scheduled": need(edit and b["status"] == "Draft", "Only admin or all-campus logins can schedule")
        need(c["status"] in ("Scheduled", "Cancelled"), "Unknown status")
        b["status"] = c["status"]; return True, "Saved"
    if a in ("reply", "pause", "optout"):
        ph = ten(c.get("phone")); pl = lead_by_phone(st); l = lead(st, pl.get(ph)) if pl.get(ph) else None
        if me["role"] == "counsellor": need(l and person_of(l["lead_owner"]) == me["person"], "Not your lead")
        else: need(me["all"] or (l and l["territory"] in me["terrs"]), "Not your campus")
        if a == "reply":
            ins = [m["creation"] for m in st["msgs"].values() if m["type"] == "Incoming" and msg_phone(m) == ph]
            need(ins and max(ins) >= fmt(t - timedelta(hours=24)), "24-hour window closed: send a template instead")
            crm_insert({"doctype": "WhatsApp Message", "type": "Outgoing", "to": "91" + ph, "message_type": "Manual", "content_type": "text",
                        "message": str(c.get("text"))[:4000], "whatsapp_account": ACC, "reference_doctype": "CRM Lead" if l else None,
                        "reference_name": l["name"] if l else None, "bulk_message_reference": "wap:" + u[:8]})
            for r in st["runs"].values():
                if r["phone"] == ph and r["status"] == "Active": r["status"] = "Paused"; add_log(r, t, "paused: replied from inbox")
            return True, "Sent"
        if a == "pause":
            for r in st["runs"].values():
                if r["phone"] == ph and r["status"] in (("Active",) if c.get("on") else ("Paused",)):
                    r["status"] = "Paused" if c.get("on") else "Active"; r["next_at"] = fmt(t); add_log(r, t, "paused" if c.get("on") else "resumed")
            return True, "Saved"
        st["optouts"][ph] = {"lead": l and l["name"], "reason": "Marked on portal", "at": fmt(t)}
        for r in st["runs"].values():
            if r["phone"] == ph and r["status"] in ("Active", "Paused"): r["status"] = "Exited"
        return True, "Saved"
    if a == "test":
        need(edit, "Ask an admin login"); ph = ten(c.get("phone")); need(len(ph) == 10, "Enter a 10-digit mobile number")
        err = send_template(st, c["template"], TEST_LEAD, ph, "wat:" + u[:8])
        need(not err, err); return True, "Sent"
    if a == "template_create":
        need(edit, "Ask an admin login to create templates")
        tp = c["tpl"]; name = str(tp.get("name") or "").strip().lower()
        need(name and re.fullmatch(r"[a-z0-9_]+", name), "Template name: lowercase letters, numbers and _ only")
        need(not any(x.get("template_name") == name for x in st.get("templates", [])), "A template with this name already exists")
        body = str(tp.get("body") or "").strip(); need(body, "Body is empty"); need(not re.search(r"\}\}\W*$", body), "Meta rejects a body that ends with a variable")
        fields, samples = [f for f in tp.get("fields") or [] if f], [str(x).replace(",", " ") for x in tp.get("samples") or []]
        need(len(fields) == len(samples), "Give one sample value for every variable")
        doc = {"doctype": "WhatsApp Templates", "template_name": name, "actual_name": name, "template": body, "category": tp.get("category") or "UTILITY",
               "language": "en", "whatsapp_account": ACC, "footer": tp.get("footer") or ""}
        if fields: doc.update(for_doctype="CRM Lead", field_names=",".join(fields), sample_values=",".join(samples))
        if tp.get("header"): doc.update(header_type="TEXT", header=tp["header"])
        btns = []
        for b in tp.get("buttons") or []:
            if b.get("type") == "url" and b.get("text") and b.get("url"): btns.append({"button_type": "Visit Website", "button_label": b["text"], "url_type": "Static", "website_url": b["url"]})
            elif b.get("type") == "reply" and b.get("text"): btns.append({"button_type": "Quick Reply", "button_label": b["text"]})
            elif b.get("type") == "call" and b.get("text") and b.get("phone"): btns.append({"button_type": "Call Phone", "button_label": b["text"], "phone_number": b["phone"]})
        if btns: doc["buttons"] = btns
        d = crm_insert(doc); return True, d.get("status") or "Submitted"
    if a == "template_sync":
        return True, "Refreshed"   # the sync at the start of every job reads template status from the CRM
    return False, "Unknown action"


# ---------------- who did what (admins only) ----------------
def _clean(x, n): return re.sub(r"[\x00-\x1f]", " ", str(x or ""))[:n]


def log_events(st, u, c, evs):
    us, n = st.setdefault("usage", {}), 0
    for ev in evs[:300]:
        at = _clean(ev.get("at"), 30)
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T[\d:.]+Z?", at): continue
        rec = {"at": at, "u": u[:16], "name": _clean(c.get("name"), 80), "e": _clean(ev.get("e"), 20), "r": _clean(ev.get("r"), 160),
               "ip": _clean(ev.get("ip") or c.get("ip"), 45), "loc": _clean(ev.get("loc") or c.get("loc"), 80), "ua": _clean(c.get("ua"), 60)}
        to = _clean(ev.get("to"), 30)
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}T[\d:.]+Z?", to): rec["to"] = to
        us[hashlib.sha1((u + at + rec["e"] + rec["r"]).encode()).hexdigest()[:12]] = rec; n += 1
    cut = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=120)).strftime("%Y-%m-%dT")
    for k in [k for k, v in us.items() if v["at"] < cut]: us.pop(k)
    return n


SUMMARY = {"lg_save": "saved lead form", "lg_publish": "published lead form to WhatsApp", "lg_toggle": "switched lead form", "lg_sheet": "set lead form Google Sheet", "lg_delete": "deleted lead form",
           "journey_save": "saved journey", "journey_toggle": "switched journey", "journey_delete": "deleted journey", "journey_enrol": "added parents to journey",
           "blast_create": "created WhatsApp blast", "blast_add": "added numbers to blast", "blast_status": "changed blast status", "reply": "replied in inbox",
           "pause": "paused/resumed journeys for a parent", "optout": "marked a parent opted out", "test": "sent a test message", "template_create": "submitted a template",
           "template_sync": "refreshed templates", "settings": "changed settings", "set_pat": "set the GitHub token"}


def describe(st, c, ok, msg):
    a = c.get("action")
    r = SUMMARY.get(a, a)
    if a in ("journey_save", "journey_toggle", "journey_delete", "journey_enrol"):
        j = c.get("journey") or st["journeys"].get(c.get("name")) or {}
        r += ": " + str(j.get("title") or c.get("name") or "")[:60] + (" ON" if a == "journey_toggle" and c.get("on") else " OFF" if a == "journey_toggle" else "")
    elif a in ("blast_create", "blast_add"): r += ": " + str((c.get("blast") or {}).get("title") or "")[:60] + " (%s)" % ("list upload" if (c.get("blast") or {}).get("numbers") is not None else "CRM leads")
    elif a == "blast_status": r += ": " + str((st["blasts"].get(c.get("name")) or {}).get("title", ""))[:60] + " -> " + str(c.get("status"))
    elif a in ("reply", "pause", "optout", "test"): r += " (…" + ten(c.get("phone"))[-4:] + ")"
    elif a == "template_create": r += ": " + str((c.get("tpl") or {}).get("name") or "")[:60]
    elif a == "settings": r += ": " + ", ".join("%s=%s" % kv for kv in (c.get("set") or {}).items())
    return r + ("" if ok else " [refused: %s]" % str(msg)[:60])


# ---------------- entry points ----------------
def run():
    st = load_state()
    sync(st); template_buttons(st); meta_info(st)
    lg_run(st)
    engine(st)
    st["last_engine"] = fmt(now())
    publish(save_state(st))


def cmd():
    c = open_cmd(os.environ["WA_DATA"])
    st = load_state()
    if c.get("action") != "usage": sync(st)
    try: ok, msg = command(st, c)
    except (ValueError, KeyError) as e: ok, msg = False, str(e) or "Missing details"
    except RuntimeError as e: ok, msg = False, str(e)
    req = str(c.get("req") or "")[:40]
    if req: st["done"][req] = {"ok": ok, "msg": msg, "at": fmt(now())}
    cut = fmt(now() - timedelta(days=2))
    st["done"] = {k: v for k, v in st["done"].items() if v["at"] >= cut}
    say("command", c.get("action"), "ok" if ok else "refused")
    if c.get("action") != "usage" and str(c.get("u") or "") in logins_cache():
        log_events(st, str(c["u"]), c, [{"at": datetime.now(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%dT%H:%M:%SZ"), "e": "action", "r": describe(st, c, ok, msg)}])
    if c.get("action") != "usage": template_buttons(st)
    publish(save_state(st))


if __name__ == "__main__":
    {"run": run, "cmd": cmd}[sys.argv[1] if len(sys.argv) > 1 else "run"]()
