# Server Script (API, allow guest): api_method "gems_waj"
# Called by the WhatsApp portal with JSON {action, token, ...}. Every call needs a valid portal token
# (GEMS WA Portal Access, sealed to hub logins). Roles: admin (everything), all (everything but settings),
# campus (own territories; blasts stay Draft until an admin/all login schedules them).
# Messages are sent only by: test (to the number typed), inbox reply (by a person), and the engine
# (journeys + scheduled blasts), which sends nothing while the master switch is off.

ACC = "GEMS Education India - Production"
P = frappe.form_dict
act = P.get("action") or ""
tok = P.get("token") or ""

def digits(s):
    return "".join([c for c in str(s or "") if c.isdigit()])

def ten(s):
    d = digits(s)
    return d[-10:] if len(d) >= 10 else d

def lst(v):
    if not v:
        return []
    if isinstance(v, list):
        return v
    try:
        r = frappe.parse_json(v)
        return r if isinstance(r, list) else []
    except Exception:
        return []

def obj(v):
    if not v:
        return {}
    if isinstance(v, dict):
        return v
    try:
        return frappe.parse_json(v) or {}
    except Exception:
        return {}

def graph_get(path):
    acc = frappe.get_doc("WhatsApp Account", ACC)
    url = (acc.url or "https://graph.facebook.com") + "/" + (acc.version or "v23.0") + "/" + path
    return frappe.make_get_request(url, headers={"Authorization": "Bearer " + acc.get_password("token")})

def can_edit():
    return ME["role"] in ("admin", "all")

def need_edit():
    if not can_edit():
        frappe.throw("Your login can view this but not change it")

def need_admin():
    if ME["role"] != "admin":
        frappe.throw("Only admin logins can do this")

def terr_filter(alias):
    if ME["all"]:
        return "", {}
    return " and " + alias + ".territory in %(terrs)s", {"terrs": tuple(ME["terrs"] or ["-"])}

def lead_ok(lead):
    if ME["all"] or not lead:
        return True
    return frappe.db.get_value("CRM Lead", lead, "territory") in ME["terrs"]

def rates():
    s = frappe.get_doc("GEMS WA Settings")
    return {"MARKETING": s.cost_marketing or 0.8631, "UTILITY": s.cost_utility or 0.115, "AUTHENTICATION": s.cost_utility or 0.115}

def audience_leads(a, limit):
    cond = ["ifnull(l.mobile_no,'') != ''"]
    prm = {}
    terrs = lst(a.get("campuses"))
    if not ME["all"]:
        terrs = [t for t in (terrs or ME["terrs"]) if t in ME["terrs"]] or ["-"]
    if terrs:
        cond.append("l.territory in %(terrs)s"); prm["terrs"] = tuple(terrs)
    st = lst(a.get("statuses"))
    if st:
        cond.append("l.status in %(st)s"); prm["st"] = tuple(st)
    else:
        cond.append("l.status not in ('Lost','Junk')")
    src = lst(a.get("sources"))
    if src:
        cond.append("l.source in %(src)s"); prm["src"] = tuple(src)
    sk = lst(a.get("skip_sources"))
    if sk:
        cond.append("ifnull(l.source,'') not in %(sk)s"); prm["sk"] = tuple(sk)
    if a.get("created_from"):
        cond.append("l.creation >= %(cf)s"); prm["cf"] = a.get("created_from")
    if a.get("created_to"):
        cond.append("l.creation < date_add(%(ct)s, interval 1 day)"); prm["ct"] = a.get("created_to")
    if a.get("converted") == "no":
        cond.append("ifnull(l.converted,0)=0")
    sql = "select l.name, l.lead_name, l.mobile_no, l.territory, l.status from `tabCRM Lead` l where " + " and ".join(cond) + " order by l.creation desc limit " + str(int(limit))
    rows = frappe.db.sql(sql, prm, as_dict=True)
    opt = set(frappe.get_all("GEMS WA Opt Out", pluck="phone", limit_page_length=0))
    seen = set()
    res = []
    for r in rows:
        t = ten(r.mobile_no)
        if len(t) != 10 or t in seen or t in opt:
            continue
        seen.add(t)
        r["phone10"] = t
        res.append(r)
    return res

# ---------------- auth ----------------
ME = None
if tok and len(tok) >= 24:
    a = frappe.db.get_value("GEMS WA Portal Access", {"token": tok, "enabled": 1}, ["name", "role", "scope", "label"], as_dict=True)
    if a:
        sc = a.scope or "all"
        ME = {"id": a.name, "role": a.role or "campus", "label": a.label or "", "all": sc == "all", "terrs": [] if sc == "all" else lst(sc)}
        frappe.db.set_value("GEMS WA Portal Access", a.name, "last_seen", frappe.utils.now_datetime(), update_modified=False)

res = None
if act == "box":
    # sign-in step: the token sealed to this hub login's public key (useless without the login's password)
    uid = str(P.get("uid") or "")[:32]
    bx = frappe.db.get_value("GEMS WA Portal Access", {"login_id": uid, "enabled": 1}, "sealed") if len(uid) == 32 else None
    res = {"sealed": bx} if bx else {"error": "This login has no access to the WhatsApp portal", "code": 403}
elif not ME:
    res = {"error": "Not signed in", "code": 401}

elif act == "me":
    s = frappe.get_doc("GEMS WA Settings")
    res = {"role": ME["role"], "label": ME["label"], "scope": "all" if ME["all"] else ME["terrs"],
           "switch": s.master_switch, "window": [s.send_start, s.send_end], "cap": s.daily_cap, "rates": rates(),
           "territories": ME["terrs"] if not ME["all"] else frappe.get_all("CRM Territory", filters={"is_group": 0}, pluck="name", limit_page_length=0),
           "statuses": frappe.get_all("CRM Lead Status", pluck="name", limit_page_length=0),
           "deal_statuses": frappe.get_all("CRM Deal Status", pluck="name", limit_page_length=0),
           "sources": frappe.get_all("CRM Lead Source", pluck="name", limit_page_length=0)}

elif act == "overview":
    days = int(P.get("days") or 30)
    since = frappe.utils.add_days(frappe.utils.nowdate(), -days + 1)
    tf, prm = terr_filter("l")
    prm["since"] = since
    j = " from `tabWhatsApp Message` m left join `tabCRM Lead` l on m.reference_doctype='CRM Lead' and l.name=m.reference_name "
    w = " where m.creation >= %(since)s" + tf
    by = frappe.db.sql("select m.type, m.status, count(*) n" + j + w + " group by m.type, m.status", prm, as_dict=True)
    daily = frappe.db.sql("select date(m.creation) d, sum(m.type='Outgoing') sent, sum(m.type='Outgoing' and m.status in ('delivered','read')) dlv, sum(m.type='Outgoing' and m.status='read') rd, sum(m.type='Outgoing' and m.status='failed') fl, sum(m.type='Incoming') inc" + j + w + " group by date(m.creation) order by d", prm, as_dict=True)
    cats = frappe.db.sql("select ifnull(t.category,'SERVICE') cat, count(*) n" + j + " left join `tabWhatsApp Templates` t on t.name=m.template" + w + " and m.type='Outgoing' and m.status!='failed' group by t.category", prm, as_dict=True)
    top = frappe.db.sql("select m.template, count(*) sent, sum(m.status in ('delivered','read')) dlv, sum(m.status='read') rd, sum(m.status='failed') fl" + j + w + " and m.type='Outgoing' and m.template is not null group by m.template order by sent desc limit 10", prm, as_dict=True)
    camp = frappe.db.sql("select ifnull(l.territory,'Not linked') t, sum(m.type='Outgoing') sent, sum(m.type='Incoming') inc" + j + w + " group by l.territory order by sent desc", prm, as_dict=True)
    runs = frappe.db.sql("select status, count(*) n from `tabGEMS WA Journey Run` group by status", as_dict=True)
    meta = {}
    try:
        acc = frappe.get_doc("WhatsApp Account", ACC)
        ph = graph_get(acc.phone_id + "?fields=display_phone_number,verified_name,quality_rating,messaging_limit_tier,name_status,throughput")
        meta = {"phone": ph.get("display_phone_number"), "name": ph.get("verified_name"), "quality": ph.get("quality_rating"),
                "tier": ph.get("messaging_limit_tier"), "name_status": ph.get("name_status"), "throughput": (ph.get("throughput") or {}).get("level")}
    except Exception as e:
        meta = {"error": str(e)[:160]}
    s = frappe.get_doc("GEMS WA Settings")
    res = {"by": by, "daily": daily, "cats": cats, "top": top, "camp": camp, "runs": runs, "meta": meta, "rates": rates(),
           "switch": s.master_switch, "last_engine": s.last_engine, "engine_log": s.engine_log}

elif act == "templates":
    rows = frappe.get_all("WhatsApp Templates", fields=["name", "template_name", "category", "status", "language", "template", "header_type", "header", "footer", "for_doctype", "field_names", "sample_values", "modified"], order_by="modified desc", limit_page_length=0)
    used = frappe.db.sql("select template, count(*) n, sum(status in ('delivered','read')) dlv, sum(status='read') rd, max(creation) last from `tabWhatsApp Message` where type='Outgoing' and template is not null group by template", as_dict=True)
    u = {}
    for x in used:
        u[x.template] = x
    bt = {}
    for b in frappe.db.sql("select parent, button_type, button_label, website_url, phone_number from `tabWhatsApp Button` where parenttype='WhatsApp Templates' order by idx", as_dict=True):
        bt.setdefault(b.parent, []).append(b)
    for r in rows:
        x = u.get(r.name)
        r["sent"] = x.n if x else 0
        r["dlv"] = x.dlv if x else 0
        r["rd"] = x.rd if x else 0
        r["last_sent"] = x.last if x else None
        r["buttons"] = bt.get(r.name) or []
    res = rows

elif act == "template_sync":
    acc = frappe.get_doc("WhatsApp Account", ACC)
    data = graph_get(acc.business_id + "/message_templates?fields=name,status,category,language&limit=250")
    n = 0
    for t in data.get("data", []):
        nm = frappe.db.get_value("WhatsApp Templates", {"actual_name": t.get("name")}, "name") or frappe.db.get_value("WhatsApp Templates", {"template_name": t.get("name")}, "name")
        if nm:
            cur = frappe.db.get_value("WhatsApp Templates", nm, ["status", "category"], as_dict=True)
            if cur.status != t.get("status") or cur.category != t.get("category"):
                frappe.db.set_value("WhatsApp Templates", nm, {"status": t.get("status"), "category": t.get("category")}, update_modified=False)
                n += 1
    res = {"checked": len(data.get("data", [])), "updated": n}

elif act == "template_create":
    need_edit()
    t = obj(P.get("tpl"))
    name = (t.get("name") or "").strip().lower()
    if not name or any([not (c.isalnum() or c == "_") for c in name]):
        frappe.throw("Template name: lowercase letters, numbers and _ only")
    if frappe.db.exists("WhatsApp Templates", {"template_name": name}):
        frappe.throw("A template with this name already exists")
    body = (t.get("body") or "").strip()
    if not body:
        frappe.throw("Body is empty")
    if body.endswith("}}"):
        frappe.throw("Meta rejects a body that ends with a variable: add a word or full stop after it")
    fields = [f for f in lst(t.get("fields")) if f]
    samples = [str(x).replace(",", " ") for x in lst(t.get("samples"))]
    if len(samples) != len(fields):
        frappe.throw("Give one sample value for every variable")
    doc = {"doctype": "WhatsApp Templates", "template_name": name, "actual_name": name, "template": body,
           "category": t.get("category") or "UTILITY", "language": t.get("language") or "en",
           "whatsapp_account": ACC, "footer": t.get("footer") or ""}
    if fields:
        doc["for_doctype"] = "CRM Lead"; doc["field_names"] = ",".join(fields); doc["sample_values"] = ",".join(samples)
    if t.get("header"):
        doc["header_type"] = "TEXT"; doc["header"] = t.get("header")
    btns = []
    for b in lst(t.get("buttons")):
        b = obj(b)
        if b.get("type") == "url" and b.get("text") and b.get("url"):
            btns.append({"button_type": "Visit Website", "button_label": b.get("text"), "url_type": "Static", "website_url": b.get("url")})
        elif b.get("type") == "reply" and b.get("text"):
            btns.append({"button_type": "Quick Reply", "button_label": b.get("text")})
        elif b.get("type") == "call" and b.get("text") and b.get("phone"):
            btns.append({"button_type": "Call Phone", "button_label": b.get("text"), "phone_number": b.get("phone")})
    if btns:
        doc["buttons"] = btns
    d = frappe.get_doc(doc).insert(ignore_permissions=True)
    res = {"name": d.name, "status": d.get("status")}

elif act == "journeys":
    js = frappe.get_all("GEMS WA Journey", fields=["name", "title", "enabled", "trigger", "trigger_value", "campuses", "skip_sources", "goal_status", "steps", "modified", "edited_by", "notes"], order_by="modified desc", limit_page_length=0)
    if not ME["all"]:
        js = [j for j in js if not lst(j.campuses) or set(lst(j.campuses)) & set(ME["terrs"])]
    st = frappe.db.sql("select journey, status, count(*) n from `tabGEMS WA Journey Run` group by journey, status", as_dict=True)
    ms = frappe.db.sql("select substring_index(substring(bulk_message_reference,5),':',1) j, count(*) sent, sum(status in ('delivered','read')) dlv, sum(status='read') rd, sum(status='failed') fl from `tabWhatsApp Message` where bulk_message_reference like 'waj:%%' group by j", as_dict=True)
    rp = frappe.db.sql("select r.journey j, count(distinct r.name) n from `tabGEMS WA Journey Run` r where exists (select 1 from `tabWhatsApp Message` m where m.type='Incoming' and right(m.`from`,10)=r.phone and m.creation>=r.started_at) group by r.journey", as_dict=True)
    for j in js:
        j["runs"] = dict([(x.status, x.n) for x in st if x.journey == j.name])
        m = [x for x in ms if x.j == j.name]
        j["msgs"] = m[0] if m else {}
        r = [x for x in rp if x.j == j.name]
        j["replied"] = r[0].n if r else 0
    res = js

elif act == "journey_save":
    need_edit()
    j = obj(P.get("journey"))
    vals = {"title": j.get("title") or "Untitled journey", "trigger": j.get("trigger") or "lead_created",
            "trigger_value": str(j.get("trigger_value") or ""), "campuses": frappe.as_json(lst(j.get("campuses"))),
            "skip_sources": frappe.as_json(lst(j.get("skip_sources"))), "goal_status": j.get("goal_status") or "",
            "steps": frappe.as_json(lst(j.get("steps"))), "notes": j.get("notes") or "", "edited_by": ME["label"]}
    if j.get("name") and frappe.db.exists("GEMS WA Journey", j.get("name")):
        d = frappe.get_doc("GEMS WA Journey", j.get("name"))
        d.update(vals)
        d.save(ignore_permissions=True)
    else:
        vals["doctype"] = "GEMS WA Journey"
        vals["enabled"] = 0
        d = frappe.get_doc(vals).insert(ignore_permissions=True)
    res = {"name": d.name}

elif act == "journey_toggle":
    need_edit()
    d = frappe.get_doc("GEMS WA Journey", P.get("name"))
    d.enabled = 1 if P.get("on") else 0
    if d.enabled:
        d.last_enrol = frappe.utils.now_datetime()   # no backfill: only events from now on
    d.save(ignore_permissions=True)
    res = {"enabled": d.enabled}

elif act == "journey_delete":
    need_edit()
    if frappe.db.count("GEMS WA Journey Run", {"journey": P.get("name")}):
        frappe.throw("This journey has run history: switch it off instead")
    frappe.delete_doc("GEMS WA Journey", P.get("name"), ignore_permissions=True)
    res = {"ok": 1}

elif act == "journey_enrol":
    # manual journeys: add the parents of an audience now
    need_edit()
    d = frappe.get_doc("GEMS WA Journey", P.get("name"))
    rows = audience_leads(obj(P.get("audience")), 20000)
    active = set(frappe.get_all("GEMS WA Journey Run", filters={"status": ["in", ["Active", "Paused"]]}, pluck="phone", limit_page_length=0))
    done = set(frappe.get_all("GEMS WA Journey Run", filters={"journey": d.name}, pluck="lead", limit_page_length=0))
    n = 0
    now = frappe.utils.now_datetime()
    for r in rows:
        if r.phone10 in active or r.name in done:
            continue
        frappe.get_doc({"doctype": "GEMS WA Journey Run", "journey": d.name, "lead": r.name, "phone": r.phone10, "campus": r.territory,
                        "pointer": "0", "status": "Active", "next_at": now, "started_at": now, "step_started": now, "log": ""}).insert(ignore_permissions=True)
        n += 1
    res = {"added": n}

elif act == "journey_runs":
    tf, prm = terr_filter("l")
    prm["j"] = P.get("name")
    res = frappe.db.sql("select r.name, r.lead, l.lead_name, r.phone, r.campus, r.pointer, r.status, r.next_at, r.started_at, r.log from `tabGEMS WA Journey Run` r left join `tabCRM Lead` l on l.name=r.lead where r.journey=%(j)s" + tf + " order by r.modified desc limit 300", prm, as_dict=True)

elif act == "audience":
    rows = audience_leads(obj(P.get("audience")), 20000)
    rate = 0
    if P.get("template"):
        rate = rates().get(frappe.db.get_value("WhatsApp Templates", P.get("template"), "category") or "UTILITY") or 0
    bc = {}
    for r in rows:
        bc[r.territory or "None"] = bc.get(r.territory or "None", 0) + 1
    res = {"count": len(rows), "cost": round(len(rows) * rate, 2), "sample": rows[:12], "by_campus": bc}

elif act == "blasts":
    rows = frappe.get_all("GEMS WA Blast", fields=["name", "title", "template", "audience", "scheduled_at", "status", "total", "sent", "failed", "created_by_login", "creation"], order_by="creation desc", limit_page_length=100)
    st = frappe.db.sql("select substring(bulk_message_reference,5) b, count(*) n, sum(status in ('delivered','read')) dlv, sum(status='read') rd, sum(status='failed') fl from `tabWhatsApp Message` where bulk_message_reference like 'wab:%%' group by b", as_dict=True)
    out = []
    for r in rows:
        m = [x for x in st if x.b == r.name]
        r["live"] = m[0] if m else {}
        if not ME["all"]:
            c = lst(obj(r.audience).get("campuses"))
            if not c or not set(c) <= set(ME["terrs"]):
                continue
        out.append(r)
    res = out

elif act == "blast_create":
    b = obj(P.get("blast"))
    tpl = b.get("template")
    if frappe.db.get_value("WhatsApp Templates", tpl, "status") != "APPROVED":
        frappe.throw("Template is not approved by Meta")
    a = obj(b.get("audience"))
    if not ME["all"]:
        a["campuses"] = [t for t in (lst(a.get("campuses")) or ME["terrs"]) if t in ME["terrs"]]
    rows = audience_leads(a, 20000)
    if not rows:
        frappe.throw("No parents match this audience")
    sched = 1 if (b.get("confirm") and can_edit()) else 0
    d = frappe.get_doc({"doctype": "GEMS WA Blast", "title": b.get("title") or tpl, "template": tpl, "audience": frappe.as_json(a),
                        "recipients": frappe.as_json([[r.name, r.phone10] for r in rows]), "total": len(rows),
                        "status": "Scheduled" if sched else "Draft", "scheduled_at": b.get("scheduled_at") or None,
                        "sent": 0, "failed": 0, "created_by_login": ME["label"]}).insert(ignore_permissions=True)
    res = {"name": d.name, "total": len(rows), "status": d.status}

elif act == "blast_status":
    d = frappe.get_doc("GEMS WA Blast", P.get("name"))
    to = P.get("status")
    if to == "Scheduled" and d.status == "Draft":
        need_edit()
        d.status = "Scheduled"
        if P.get("scheduled_at"):
            d.scheduled_at = P.get("scheduled_at")
    elif to == "Cancelled" and d.status in ("Draft", "Scheduled", "Sending"):
        d.status = "Cancelled"
    else:
        frappe.throw("Cannot change this blast now")
    d.save(ignore_permissions=True)
    res = {"status": d.status}

elif act == "inbox":
    tf, prm = terr_filter("l")
    rows = frappe.db.sql("""select right(if(m.type='Incoming', m.`from`, m.`to`),10) ph, max(m.creation) last,
        sum(m.type='Incoming') inc, max(if(m.type='Incoming', m.creation, null)) last_in,
        max(if(m.reference_doctype='CRM Lead', m.reference_name, null)) lead
        from `tabWhatsApp Message` m left join `tabCRM Lead` l on m.reference_doctype='CRM Lead' and l.name=m.reference_name
        where m.creation >= date_sub(now(), interval 45 day)""" + tf + """
        group by ph having inc > 0 order by last desc limit 120""", prm, as_dict=True)
    phs = [r.ph for r in rows]
    lastmsg = {}
    if phs:
        for x in frappe.db.sql("""select right(if(type='Incoming',`from`,`to`),10) ph, type, message, template, creation from `tabWhatsApp Message`
            where creation >= date_sub(now(), interval 45 day) and right(if(type='Incoming',`from`,`to`),10) in %(p)s order by creation desc""", {"p": tuple(phs)}, as_dict=True):
            if x.ph not in lastmsg:
                lastmsg[x.ph] = x
    leads = [r.lead for r in rows if r.lead]
    info = {}
    if leads:
        for x in frappe.get_all("CRM Lead", filters={"name": ["in", leads]}, fields=["name", "lead_name", "territory", "status", "lead_owner"], limit_page_length=0):
            info[x.name] = x
    paused = set(frappe.get_all("GEMS WA Journey Run", filters={"status": "Paused"}, pluck="phone", limit_page_length=0))
    opt = set(frappe.get_all("GEMS WA Opt Out", pluck="phone", limit_page_length=0))
    for r in rows:
        r["info"] = info.get(r.lead)
        r["last_msg"] = lastmsg.get(r.ph)
        r["paused"] = 1 if r.ph in paused else 0
        r["opted_out"] = 1 if r.ph in opt else 0
    res = rows

elif act == "thread":
    ph = ten(P.get("phone"))
    msgs = frappe.db.sql("""select m.name, m.type, m.status, m.message, m.template, m.content_type, m.creation, m.reference_doctype, m.reference_name, m.owner, m.bulk_message_reference
        from `tabWhatsApp Message` m where right(if(m.type='Incoming', m.`from`, m.`to`),10)=%(p)s order by m.creation desc limit 150""", {"p": ph}, as_dict=True)
    lead = None
    for m in msgs:
        if m.reference_doctype == "CRM Lead" and m.reference_name:
            lead = m.reference_name
            break
    if not lead:
        lead = frappe.db.get_value("CRM Lead", {"mobile_no": ["like", "%" + ph]}, "name")
    if not lead_ok(lead):
        frappe.throw("Not your campus")
    li = frappe.db.get_value("CRM Lead", lead, ["name", "lead_name", "territory", "status", "lead_owner", "source", "creation"], as_dict=True) if lead else None
    runs = frappe.get_all("GEMS WA Journey Run", filters={"phone": ph}, fields=["name", "journey", "status", "pointer", "next_at"], limit_page_length=20)
    for r in runs:
        r["title"] = frappe.db.get_value("GEMS WA Journey", r.journey, "title")
    last_in = None
    for m in msgs:
        if m.type == "Incoming":
            last_in = m.creation
            break
    res = {"msgs": list(reversed(msgs)), "lead": li, "runs": runs, "opted_out": 1 if frappe.db.exists("GEMS WA Opt Out", ph) else 0,
           "window_open": 1 if last_in and frappe.utils.time_diff_in_hours(frappe.utils.now_datetime(), last_in) < 24 else 0}

elif act == "reply":
    ph = ten(P.get("phone"))
    text = (P.get("text") or "").strip()
    if not text:
        frappe.throw("Empty message")
    last_in = frappe.db.sql("select max(creation) from `tabWhatsApp Message` where type='Incoming' and right(`from`,10)=%(p)s", {"p": ph})[0][0]
    if not last_in or frappe.utils.time_diff_in_hours(frappe.utils.now_datetime(), last_in) >= 24:
        frappe.throw("The 24-hour reply window is closed: send an approved template instead")
    lead = frappe.db.get_value("CRM Lead", {"mobile_no": ["like", "%" + ph]}, "name")
    if not lead_ok(lead):
        frappe.throw("Not your campus")
    d = frappe.get_doc({"doctype": "WhatsApp Message", "type": "Outgoing", "to": "91" + ph, "message": text, "content_type": "text",
                        "message_type": "Manual", "whatsapp_account": ACC, "reference_doctype": "CRM Lead" if lead else None,
                        "reference_name": lead, "bulk_message_reference": "wap:" + ME["id"][:12]}).insert(ignore_permissions=True)
    for r in frappe.get_all("GEMS WA Journey Run", filters={"phone": ph, "status": "Active"}, pluck="name"):
        frappe.db.set_value("GEMS WA Journey Run", r, "status", "Paused")
    res = {"name": d.name}

elif act == "pause":
    ph = ten(P.get("phone"))
    to = "Paused" if P.get("on") else "Active"
    frm = "Active" if P.get("on") else "Paused"
    for r in frappe.get_all("GEMS WA Journey Run", filters={"phone": ph, "status": frm}, pluck="name"):
        frappe.db.set_value("GEMS WA Journey Run", r, "status", to)
    res = {"ok": 1}

elif act == "optout":
    ph = ten(P.get("phone"))
    if P.get("on"):
        if not frappe.db.exists("GEMS WA Opt Out", ph):
            frappe.get_doc({"doctype": "GEMS WA Opt Out", "phone": ph, "reason": "Marked in portal by " + ME["label"]}).insert(ignore_permissions=True)
        for r in frappe.get_all("GEMS WA Journey Run", filters={"phone": ph, "status": ["in", ["Active", "Paused"]]}, pluck="name"):
            frappe.db.set_value("GEMS WA Journey Run", r, "status", "Exited")
    else:
        need_edit()
        if frappe.db.exists("GEMS WA Opt Out", ph):
            frappe.delete_doc("GEMS WA Opt Out", ph, ignore_permissions=True)
    res = {"ok": 1}

elif act == "contacts":
    q = (P.get("q") or "").strip()
    tf, prm = terr_filter("l")
    cond = ""
    if q:
        cond = " and (l.lead_name like %(q)s or l.mobile_no like %(q)s or l.name like %(q)s)"
        prm["q"] = "%" + q + "%"
    rows = frappe.db.sql("select l.name, l.lead_name, l.mobile_no, l.territory, l.status, l.source, l.creation from `tabCRM Lead` l where 1=1" + tf + cond + " order by l.creation desc limit 100", prm, as_dict=True)
    phs = [ten(r.mobile_no) for r in rows if len(ten(r.mobile_no)) == 10]
    last = {}
    if phs:
        for x in frappe.db.sql("select right(if(type='Incoming',`from`,`to`),10) ph, max(creation) last, count(*) n, sum(type='Incoming') inc from `tabWhatsApp Message` where right(if(type='Incoming',`from`,`to`),10) in %(p)s group by ph", {"p": tuple(phs)}, as_dict=True):
            last[x.ph] = x
    opt = set(frappe.get_all("GEMS WA Opt Out", pluck="phone", limit_page_length=0))
    for r in rows:
        t = ten(r.mobile_no)
        r["phone10"] = t
        r["wa"] = last.get(t)
        r["opted_out"] = 1 if t in opt else 0
    res = rows

elif act == "settings":
    s = frappe.get_doc("GEMS WA Settings")
    if P.get("set"):
        need_admin()
        v = obj(P.get("set"))
        for k in ("master_switch", "send_start", "send_end", "daily_cap", "per_run"):
            if k in v:
                s.set(k, v.get(k))
        s.save(ignore_permissions=True)
    res = {"master_switch": s.master_switch, "send_start": s.send_start, "send_end": s.send_end, "daily_cap": s.daily_cap,
           "per_run": s.per_run, "last_engine": s.last_engine, "engine_log": s.engine_log, "optouts": frappe.db.count("GEMS WA Opt Out"),
           "access": frappe.get_all("GEMS WA Portal Access", fields=["label", "role", "enabled", "last_seen"], order_by="last_seen desc", limit_page_length=0) if ME["role"] == "admin" else []}

elif act == "test":
    need_edit()
    tpl = P.get("template")
    t = ten(P.get("phone"))
    if len(t) != 10:
        frappe.throw("Enter a 10-digit mobile number")
    if frappe.db.get_value("WhatsApp Templates", tpl, "status") != "APPROVED":
        frappe.throw("Template is not approved")
    lead = P.get("lead") or "CRM-LEAD-2026-03912"
    fd = frappe.db.get_value("WhatsApp Templates", tpl, "for_doctype") or "CRM Lead"
    ref = lead
    if fd == "CRM Deal":
        ref = frappe.db.get_value("CRM Deal", {"lead": lead}, "name") or "00092"
    d = frappe.get_doc({"doctype": "WhatsApp Message", "type": "Outgoing", "to": "91" + t, "message_type": "Template", "use_template": 1,
                        "template": tpl, "content_type": "text", "whatsapp_account": ACC, "reference_doctype": fd,
                        "reference_name": ref, "bulk_message_reference": "wat:" + ME["id"][:12]}).insert(ignore_permissions=True)
    res = {"name": d.name}

else:
    res = {"error": "Unknown action"}

frappe.response["message"] = res
