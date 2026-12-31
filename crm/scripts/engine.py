# Server Script (Scheduler Event, cron "*/10 9-18 * * *" IST): GEMS WhatsApp journeys + blasts engine
# Every 10 minutes, 9 am-7 pm. With the master switch off it reads one setting and stops.
# Steps of a journey (JSON list): send{template} | wait{amount,unit(minutes|hours|days),until_reply}
#   | cond{check(status_in|deal_status_in|replied), value, yes:[...], no:[...]} | task{title} | status{value}
#   | note{text} | handoff{} | exit{}
# Pointer: "3" on the main line, "3.yes.1" inside a branch.

ACC = "GEMS Education India - Production"
S = frappe.get_doc("GEMS WA Settings")
NOW = frappe.utils.now_datetime()
LOG = []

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

def in_window():
    h = NOW.hour
    return h >= int(S.send_start or 9) and h < int(S.send_end or 19)

def node_at(steps, ptr):
    parts = str(ptr).split(".")
    try:
        cur = steps[int(parts[0])]
        if len(parts) == 3:
            cur = (cur.get(parts[1]) or [])[int(parts[2])]
        return cur
    except Exception:
        return None

def next_ptr(steps, ptr):
    parts = str(ptr).split(".")
    if len(parts) == 3:
        br = (steps[int(parts[0])].get(parts[1]) or [])
        if int(parts[2]) + 1 < len(br):
            return parts[0] + "." + parts[1] + "." + str(int(parts[2]) + 1)
        return str(int(parts[0]) + 1)
    return str(int(parts[0]) + 1)

def replied_since(phone, since):
    return frappe.db.sql("select count(*) from `tabWhatsApp Message` where type='Incoming' and right(`from`,10)=%(p)s and creation>=%(s)s", {"p": phone, "s": since})[0][0] > 0

def sent_today(phone):
    return frappe.db.sql("select count(*) from `tabWhatsApp Message` where type='Outgoing' and bulk_message_reference like 'waj:%%' and right(`to`,10)=%(p)s and creation>=%(d)s", {"p": phone, "d": frappe.utils.nowdate()})[0][0]

def send_template(tpl, lead, phone, ref):
    fd = frappe.db.get_value("WhatsApp Templates", tpl, "for_doctype") or "CRM Lead"
    rn = lead
    if fd == "CRM Deal":
        rn = frappe.db.get_value("CRM Deal", {"lead": lead}, "name")
        if not rn:
            return "no deal for template"
    frappe.get_doc({"doctype": "WhatsApp Message", "type": "Outgoing", "to": "91" + phone, "message_type": "Template", "use_template": 1,
                    "template": tpl, "content_type": "text", "whatsapp_account": ACC, "reference_doctype": fd, "reference_name": rn,
                    "bulk_message_reference": ref}).insert(ignore_permissions=True)
    return ""

def add_log(run, text):
    return ((run.log or "") + "\n" + frappe.utils.format_datetime(NOW, "dd-MM HH:mm") + " " + text)[-3000:]

if S.master_switch and in_window():
    budget = int(S.per_run or 150)
    sent = 0

    # 1. opt-outs: parents who replied STOP
    since = S.last_optout_scan or frappe.utils.add_days(NOW, -1)
    for m in frappe.db.sql("select `from` f, reference_name r, message from `tabWhatsApp Message` where type='Incoming' and creation>=%(s)s", {"s": since}, as_dict=True):
        if (m.message or "").strip().upper() in ("STOP", "UNSUBSCRIBE", "STOP ALL", "OPT OUT"):
            ph = ten(m.f)
            if ph and not frappe.db.exists("GEMS WA Opt Out", ph):
                frappe.get_doc({"doctype": "GEMS WA Opt Out", "phone": ph, "lead": m.r if (m.r or "").startswith("CRM-LEAD") else None, "reason": "Replied STOP"}).insert(ignore_permissions=True)
            for r in frappe.get_all("GEMS WA Journey Run", filters={"phone": ph, "status": ["in", ["Active", "Paused"]]}, pluck="name"):
                frappe.db.set_value("GEMS WA Journey Run", r, "status", "Exited")
    frappe.db.set_single_value("GEMS WA Settings", "last_optout_scan", NOW)
    OPT = set(frappe.get_all("GEMS WA Opt Out", pluck="phone", limit_page_length=0))

    # 2. enrol new parents into switched-on journeys
    journeys = frappe.get_all("GEMS WA Journey", filters={"enabled": 1}, fields=["name", "title", "trigger", "trigger_value", "campuses", "skip_sources", "last_enrol", "goal_status"], limit_page_length=0)
    busy = set(frappe.get_all("GEMS WA Journey Run", filters={"status": ["in", ["Active", "Paused"]]}, pluck="phone", limit_page_length=0))
    for j in journeys:
        frm = j.last_enrol or NOW
        terrs = lst(j.campuses)
        skip = lst(j.skip_sources)
        cand = []
        if j.trigger == "lead_created":
            cand = frappe.db.sql("select name, mobile_no, territory, source, status from `tabCRM Lead` where creation>=%(f)s and creation<%(n)s", {"f": frm, "n": NOW}, as_dict=True)
        elif j.trigger == "lead_status":
            cand = frappe.db.sql("select name, mobile_no, territory, source, status from `tabCRM Lead` where status=%(v)s and modified>=%(f)s and modified<%(n)s", {"v": j.trigger_value, "f": frm, "n": NOW}, as_dict=True)
        elif j.trigger == "deal_status":
            cand = frappe.db.sql("select l.name, l.mobile_no, l.territory, l.source, l.status from `tabCRM Deal` d join `tabCRM Lead` l on l.name=d.lead where d.status=%(v)s and d.modified>=%(f)s and d.modified<%(n)s", {"v": j.trigger_value, "f": frm, "n": NOW}, as_dict=True)
        elif j.trigger == "call_not_answered":
            need = int(j.trigger_value or 2)
            nums = frappe.db.sql("select distinct right(`to`,10) p from `tabCRM Call Log` where type='Outgoing' and status in ('No Answer','Busy') and creation>=%(f)s and creation<%(n)s", {"f": frm, "n": NOW}, as_dict=True)
            for x in nums:
                tot = frappe.db.sql("select count(*) from `tabCRM Call Log` where type='Outgoing' and status in ('No Answer','Busy') and right(`to`,10)=%(p)s and creation>=date_sub(%(n)s, interval 14 day)", {"p": x.p, "n": NOW})[0][0]
                conn = frappe.db.sql("select count(*) from `tabCRM Call Log` where status='Completed' and ifnull(duration,0)>0 and right(`to`,10)=%(p)s and creation>=date_sub(%(n)s, interval 14 day)", {"p": x.p, "n": NOW})[0][0]
                if tot >= need and not conn:
                    l = frappe.db.sql("select name, mobile_no, territory, source, status from `tabCRM Lead` where mobile_no like %(p)s order by creation desc limit 1", {"p": "%" + x.p}, as_dict=True)
                    cand = cand + l
        elif j.trigger == "inactive_days":
            nd = int(j.trigger_value or 30)
            cand = frappe.db.sql("select name, mobile_no, territory, source, status from `tabCRM Lead` where status in ('New','Contacted') and modified < date_sub(%(n)s, interval %(d)s day) and modified >= date_sub(%(f)s, interval %(d)s day) limit 500", {"n": NOW, "f": frm, "d": nd}, as_dict=True)
        added = 0
        done = set(frappe.get_all("GEMS WA Journey Run", filters={"journey": j.name}, pluck="lead", limit_page_length=0)) if cand else set()
        for c in cand:
            ph = ten(c.mobile_no)
            if len(ph) != 10 or ph in busy or ph in OPT or c.name in done:
                continue
            if terrs and c.territory not in terrs:
                continue
            if skip and (c.source or "") in skip:
                continue
            if c.status in ("Lost", "Junk"):
                continue
            frappe.get_doc({"doctype": "GEMS WA Journey Run", "journey": j.name, "lead": c.name, "phone": ph, "campus": c.territory,
                            "pointer": "0", "status": "Active", "next_at": NOW, "started_at": NOW, "step_started": NOW, "log": ""}).insert(ignore_permissions=True)
            busy.add(ph)
            done.add(c.name)
            added += 1
        frappe.db.set_value("GEMS WA Journey", j.name, "last_enrol", NOW, update_modified=False)
        if added:
            LOG.append(j.title + ": +" + str(added))

    # 3. move due runs forward
    on = dict([(j.name, j) for j in journeys])
    due = frappe.get_all("GEMS WA Journey Run", filters={"status": "Active", "next_at": ["<=", NOW]}, fields=["name"], order_by="next_at asc", limit_page_length=budget * 2)
    for d in due:
        if sent >= budget:
            break
        run = frappe.get_doc("GEMS WA Journey Run", d.name)
        j = on.get(run.journey)
        if not j:
            continue   # journey switched off: run waits
        steps = lst(frappe.db.get_value("GEMS WA Journey", run.journey, "steps"))
        lead = frappe.db.get_value("CRM Lead", run.lead, ["status", "territory"], as_dict=True) or {}
        if run.phone in OPT:
            run.status = "Exited"; run.log = add_log(run, "opted out"); run.save(ignore_permissions=True); continue
        if lead.get("status") in ("Lost", "Junk"):
            run.status = "Exited"; run.log = add_log(run, "lead " + lead.get("status")); run.save(ignore_permissions=True); continue
        if j.goal_status and lead.get("status") == j.goal_status:
            run.status = "Goal"; run.log = add_log(run, "goal reached: " + j.goal_status); run.save(ignore_permissions=True); continue
        hops = 0
        while hops < 12 and run.status == "Active":
            hops += 1
            n = node_at(steps, run.pointer)
            if not n:
                run.status = "Done"; run.log = add_log(run, "finished"); break
            t = n.get("type")
            if t == "send":
                cap = int(S.daily_cap or 0)
                if cap and sent_today(run.phone) >= cap:
                    run.next_at = frappe.utils.get_datetime(frappe.utils.add_days(frappe.utils.nowdate(), 1) + " %02d:05:00" % int(S.send_start or 9))
                    run.log = add_log(run, "daily limit, moved to tomorrow"); break
                if frappe.db.get_value("WhatsApp Templates", n.get("template"), "status") != "APPROVED":
                    run.status = "Failed"; run.log = add_log(run, "template not approved: " + str(n.get("template"))); break
                try:
                    err = send_template(n.get("template"), run.lead, run.phone, "waj:" + run.journey + ":" + run.name)
                except Exception as e:
                    err = str(e)[:140]
                if err:
                    run.status = "Failed"; run.log = add_log(run, "send failed: " + err); break
                sent += 1
                run.log = add_log(run, "sent " + str(n.get("template")))
                run.pointer = next_ptr(steps, run.pointer); run.step_started = NOW
                if sent >= budget:
                    run.next_at = NOW; break
            elif t == "wait":
                amt = int(n.get("amount") or 1)
                unit = n.get("unit") or "days"
                mins = amt * (1440 if unit == "days" else 60 if unit == "hours" else 1)
                until = frappe.utils.add_to_date(run.step_started, minutes=mins)
                if n.get("until_reply") and replied_since(run.phone, run.step_started):
                    run.pointer = next_ptr(steps, run.pointer); run.step_started = NOW; continue
                if until <= NOW:
                    run.pointer = next_ptr(steps, run.pointer); run.step_started = NOW; continue
                run.next_at = until if not n.get("until_reply") else min(until, frappe.utils.add_to_date(NOW, minutes=10))
                break
            elif t == "cond":
                ck = n.get("check")
                vals = [x.strip() for x in str(n.get("value") or "").split(",") if x.strip()]
                ok = False
                if ck == "status_in":
                    ok = lead.get("status") in vals
                elif ck == "deal_status_in":
                    ok = bool(frappe.db.exists("CRM Deal", {"lead": run.lead, "status": ["in", vals or ["-"]]}))
                elif ck == "replied":
                    ok = replied_since(run.phone, run.started_at)
                br = "yes" if ok else "no"
                run.log = add_log(run, "check " + str(ck) + ": " + br)
                if n.get(br):
                    run.pointer = run.pointer.split(".")[0] + "." + br + ".0"
                else:
                    run.pointer = next_ptr(steps, run.pointer.split(".")[0])
                run.step_started = NOW
            elif t == "task":
                owner = frappe.db.get_value("CRM Lead", run.lead, "lead_owner")
                frappe.get_doc({"doctype": "CRM Task", "title": n.get("title") or "Follow up WhatsApp journey", "reference_doctype": "CRM Lead",
                                "reference_docname": run.lead, "assigned_to": owner, "status": "Todo", "priority": "Medium",
                                "due_date": NOW}).insert(ignore_permissions=True)
                run.log = add_log(run, "task created"); run.pointer = next_ptr(steps, run.pointer)
            elif t == "status":
                if n.get("value"):
                    frappe.db.set_value("CRM Lead", run.lead, "status", n.get("value"))
                run.log = add_log(run, "status " + str(n.get("value"))); run.pointer = next_ptr(steps, run.pointer)
            elif t == "note":
                frappe.get_doc({"doctype": "FCRM Note", "title": "WhatsApp journey", "content": n.get("text") or "", "reference_doctype": "CRM Lead",
                                "reference_docname": run.lead}).insert(ignore_permissions=True)
                run.log = add_log(run, "note added"); run.pointer = next_ptr(steps, run.pointer)
            elif t == "handoff":
                run.status = "Paused"; run.log = add_log(run, "handed to counsellor"); break
            elif t == "exit":
                run.status = "Done"; run.log = add_log(run, "exit step"); break
            else:
                run.pointer = next_ptr(steps, run.pointer)
        run.save(ignore_permissions=True)
        frappe.db.commit()

    # 4. scheduled blasts, oldest first, with what is left of this run's batch
    for b in frappe.get_all("GEMS WA Blast", filters={"status": ["in", ["Scheduled", "Sending"]]}, fields=["name"], order_by="creation asc", limit_page_length=5):
        if sent >= budget:
            break
        bl = frappe.get_doc("GEMS WA Blast", b.name)
        if bl.scheduled_at and frappe.utils.get_datetime(bl.scheduled_at) > NOW:
            continue
        if frappe.db.get_value("WhatsApp Templates", bl.template, "status") != "APPROVED":
            bl.status = "Cancelled"; bl.save(ignore_permissions=True); LOG.append(bl.title + ": template not approved, cancelled"); continue
        ref = "wab:" + bl.name
        done = set([ten(x) for x in frappe.get_all("WhatsApp Message", filters={"bulk_message_reference": ref}, pluck="to", limit_page_length=0)])
        todo = [r for r in lst(bl.recipients) if r[1] not in done and r[1] not in OPT]
        bl.status = "Sending"
        ok = 0
        bad = 0
        for r in todo[: budget - sent]:
            try:
                err = send_template(bl.template, r[0], r[1], ref)
            except Exception as e:
                err = str(e)[:100]
            if err:
                bad += 1
            else:
                ok += 1
            frappe.db.commit()
        sent += ok
        bl.sent = (bl.sent or 0) + ok
        bl.failed = (bl.failed or 0) + bad
        if len(todo) <= ok + bad:
            bl.status = "Done"
        bl.save(ignore_permissions=True)
        LOG.append(bl.title + ": sent " + str(ok))

    frappe.db.set_single_value("GEMS WA Settings", "last_engine", NOW)
    frappe.db.set_single_value("GEMS WA Settings", "engine_log", (frappe.utils.format_datetime(NOW, "dd-MM HH:mm") + " sent " + str(sent) + "; " + "; ".join(LOG))[:500])
    frappe.db.commit()
