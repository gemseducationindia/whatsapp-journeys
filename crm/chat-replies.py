# GEMS WhatsApp chat journeys: instant replies. Server Script: DocType Event, WhatsApp Message, After Insert.
LG_ONLY = []   # while testing: only these numbers get replies (empty = everyone)


def lg_main(doc, LG_ONLY):
    # ==== chat core: plain Python with no imports, no regex and no names starting with "_", so the very same text runs in the CRM Server Script ====
    LG_RETRY = {"name": "Please type your name.", "number": "Please reply with a number.", "email": "Please type a valid email address.", "text": "Please type your answer.", "date": "Please type a date, e.g. 15 Jan."}


    def lg_fill(text, ans, keys):
        s = str(text or "")
        for k in keys:
            s = s.replace("{" + k + "}", str(ans.get(k) or ""))
        return s.replace("  ", " ").replace(" !", "!").replace(" ,", ",")


    def lg_valid(kind, v):
        v = str(v or "").strip()
        if not v or len(v) > 500: return False
        letters = len([ch for ch in v if ch.isalpha()])
        digits = len([ch for ch in v if ch.isdigit()])
        if kind == "name": return letters >= 2 and digits < 4
        if kind == "number":
            w = v.replace(" ", "").replace(",", "")
            return w.isdigit() and len(w) <= 6
        if kind == "email":
            parts = v.split("@")
            return len(parts) == 2 and " " not in v and len(parts[0]) > 0 and "." in parts[1] and len(parts[1].split(".")[-1]) >= 2
        return True


    def lg_code(text, codes):
        """Finds a journey code like KAL1 or KAL1-ADS in a parent's message. Returns [code, source] or None."""
        up = str(text or "").upper()
        for code in codes:
            i = up.find(code)
            while i >= 0:
                before = up[i - 1] if i > 0 else " "
                after = up[i + len(code)] if i + len(code) < len(up) else " "
                if not before.isalnum() and not after.isalnum():
                    src = ""
                    if after == "-":
                        j = i + len(code) + 1
                        while j < len(up) and (up[j].isalnum() or up[j] == "_") and len(src) < 10:
                            src += up[j]; j += 1
                    return [code, src]
                i = up.find(code, i + 1)
        return None


    def lg_emit(s, sess, keys, out, extra):
        body = lg_fill(s.get("text"), sess["ans"], keys)
        if extra: body = extra + "\n\n" + body
        body = body.strip()
        if s["type"] == "pick":
            opts = []
            for i in range(len(s["opts"])):
                opts.append({"id": s["opts"][i]["t"], "title": s["opts"][i]["t"]})   # id = the button text, so the CRM chat shows what the parent tapped
            out.append({"text": body or "Please choose:", "opts": opts})
        elif body:
            out.append({"text": body})


    def lg_go(j, steps, keys, sess, sid, out, ev):
        n = 0
        while sid and sid in steps and n < 25:
            n += 1
            s = steps[sid]
            sess["at"] = sid
            if sid not in sess["path"]: sess["path"].append(sid)
            lg_emit(s, sess, keys, out, "")
            if s["type"] == "ask" or s["type"] == "pick": return
            if s["type"] == "lead":
                sess["lead"] = 1; ev.append("lead")
            if s["type"] == "human":
                sess["human"] = 1; ev.append("human"); break
            if s["type"] == "end": break
            sid = s.get("next") or ""
        sess["at"] = ""
        sess["done"] = 1


    def lg_step(j, sess, inc):
        """One parent message through a chat journey (inc None = start). Same rules as the page's test chat (app.js lgStep).
        sess: {at, ans, path, done, lead, human}. Returns [outgoing messages, events]."""
        steps = {}
        keys = []
        for s in j["steps"]:
            steps[s["id"]] = s
            if s.get("save"): keys.append(s["save"])
        out = []
        ev = []
        if inc is None or not sess.get("at"):
            sess["at"] = ""
            sess["done"] = 0
            lg_go(j, steps, keys, sess, j["steps"][0]["id"] if j["steps"] else "", out, ev)
            return [out, ev]
        s = steps.get(sess["at"])
        if not s:
            sess["done"] = 1
            return [out, ev]
        txt = str(inc.get("text") or "").strip()
        if s["type"] == "pick":
            pick = None
            bid = str(inc.get("id") or "")
            if bid.startswith(s["id"] + "."):
                k = bid.split(".")[-1]
                if k.isdigit() and int(k) < len(s["opts"]): pick = s["opts"][int(k)]
            if pick is None and txt:
                for o in s["opts"]:
                    if o["t"].lower() == txt.lower(): pick = o
                if pick is None and txt.isdigit() and 1 <= int(txt) <= len(s["opts"]): pick = s["opts"][int(txt) - 1]
            if pick is None:
                lg_emit(s, sess, keys, out, "Please tap one of the options below 👇")
                return [out, ev]
            if s.get("save"): sess["ans"][s["save"]] = pick["t"]
            lg_go(j, steps, keys, sess, pick.get("go") or s.get("next") or "", out, ev)
            return [out, ev]
        if s["type"] == "ask":
            if not lg_valid(s.get("kind") or "text", txt):
                out.append({"text": s.get("retry") or LG_RETRY.get(s.get("kind") or "text") or "Please type your answer."})
                return [out, ev]
            if s.get("save"): sess["ans"][s["save"]] = txt[:300]
            lg_go(j, steps, keys, sess, s.get("next") or "", out, ev)
        return [out, ev]


    def lg_replay(j, incoming):
        """Replays a whole chat from its start message. incoming: [{"text", "id"}] after the start. Returns [sess, outgoing for the last message, events of the last message]."""
        sess = {"ans": {}, "path": [], "at": "", "done": 0, "lead": 0, "human": 0}
        r = lg_step(j, sess, None)
        for inc in incoming:
            if sess.get("done"): return [sess, [], []]
            r = lg_step(j, sess, inc)
        return [sess, r[0], r[1]]

    # ---- GEMS WhatsApp chat journeys: instant replies (built by crm_script.py, do not edit here) ----
    # Cheap exit for every message that is not part of a chat journey: no web call, no extra query.
    def lg_crm_reply(doc):
        if doc.type != "Incoming" or not doc.get("from"): return
        ph = "".join([ch for ch in str(doc.get("from")) if ch.isdigit()])[-10:]
        if len(ph) < 10 or (LG_ONLY and ph not in LG_ONLY): return
        since = str(frappe.utils.add_to_date(frappe.utils.now_datetime(), hours=-23))[:19]
        text = str(doc.message or "")
        if "CODE" not in text.upper():
            busy = frappe.get_all("WhatsApp Message", filters={"type": "Outgoing", "to": ["like", "%" + ph], "creation": [">=", since],
                                  "bulk_message_reference": ["like", "wal:%"]}, fields=["name"], limit_page_length=1)
            if not busy: return
        cfg = frappe.make_get_request("https://gemseducationindia.github.io/whatsapp-journeys/chat.json?m=" + str(frappe.utils.now_datetime())[:16].replace(" ", "T"))
        if isinstance(cfg, str): cfg = json.loads(cfg)
        js = {}
        for j in cfg.get("journeys") or []: js[j["code"]] = j
        if not js: return
        ms = frappe.get_all("WhatsApp Message", filters={"type": "Incoming", "from": ["like", "%" + ph], "creation": [">=", since]},
                            fields=["name", "message", "content_type", "creation"], order_by="creation asc", limit_page_length=120)
        if not ms or ms[-1].name != doc.name: return   # only the newest message gets an answer
        start = -1
        j = None
        for i in range(len(ms)):
            m = ms[i]
            if (m.content_type or "text") == "text":
                hit = lg_code(m.message, list(js.keys()))
                if hit and js[hit[0]]["on_at"] <= str(m.creation)[:19]:
                    start = i
                    j = js[hit[0]]
        if j is None: return
        incs = []
        for m in ms[start + 1:]:
            incs.append({"text": m.message or "", "id": (m.message or "") if m.content_type == "button" else ""})
        if incs: outs = lg_replay(j, incs)[1]
        else: outs = lg_step(j, {"ans": {}, "path": [], "at": ""}, None)[0]
        if not outs: return
        rdt = doc.reference_doctype
        rdn = doc.reference_name
        if not (rdt and rdn):   # link the chat to the parent's lead (newest lead with this mobile), so it shows on the lead's WhatsApp tab
            ld = frappe.get_all("CRM Lead", filters={"mobile_no": ["like", "%" + ph]}, fields=["name"], order_by="modified desc", limit_page_length=1)
            if ld:
                rdt = "CRM Lead"
                rdn = ld[0].name
                frappe.db.set_value("WhatsApp Message", doc.name, {"reference_doctype": rdt, "reference_name": rdn}, update_modified=False)
        for o in outs:
            msg = {"doctype": "WhatsApp Message", "type": "Outgoing", "to": "91" + ph, "message": o["text"], "content_type": "text",
                   "whatsapp_account": doc.whatsapp_account, "bulk_message_reference": "wal:" + j["id"]}
            if rdt and rdn:
                msg["reference_doctype"] = rdt
                msg["reference_name"] = rdn
            if o.get("opts"):
                msg["content_type"] = "interactive"
                msg["buttons"] = json.dumps(o["opts"])
            frappe.get_doc(msg).insert(ignore_permissions=True)


    lg_crm_reply(doc)


try:
    lg_main(doc, LG_ONLY)
except Exception:
    frappe.log_error("GEMS chat journeys reply failed")
