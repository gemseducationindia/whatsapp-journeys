"""Builds crm/chat-replies.py: the CRM Server Script that answers chat journeys instantly.
Server Script settings: Script Type "DocType Event", Reference DocType "WhatsApp Message", DocType Event "After Insert".
The chat rules are copied word for word from wa.py (between the "chat core" markers), so the page, the engine and the CRM all behave the same."""
src = open("wa.py", encoding="utf-8").read()
core = src[src.index("# ==== chat core"):src.index("# ==== end of chat core ====")]
body = '''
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


try:
    lg_crm_reply(doc)
except Exception:
    frappe.log_error("GEMS chat journeys reply failed")
'''
# Frappe runs Server Scripts with separate globals and locals, so top-level names are not visible inside functions.
# Everything therefore lives inside one function (nested functions see each other through the enclosing scope).
head, tail = body.split("\ntry:\n")
inner = core + head.replace("def lg_crm_reply(doc):", "def lg_crm_reply(doc):", 1) + "\nlg_crm_reply(doc)\n"
inner = "\n".join(("    " + ln) if ln.strip() else "" for ln in inner.split("\n"))
out = "# GEMS WhatsApp chat journeys: instant replies. Server Script: DocType Event, WhatsApp Message, After Insert.\nLG_ONLY = []   # while testing: only these numbers get replies (empty = everyone)\n\n\ndef lg_main(doc, LG_ONLY):\n" + inner + "\n\ntry:\n    lg_main(doc, LG_ONLY)\nexcept Exception:\n    frappe.log_error(\"GEMS chat journeys reply failed\")\n"
open("crm/chat-replies.py", "w", encoding="utf-8").write(out)
print("built crm/chat-replies.py")
