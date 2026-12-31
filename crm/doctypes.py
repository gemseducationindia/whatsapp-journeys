# Custom DocTypes for the WhatsApp portal (module Custom, System Manager only).
# deploy.py creates any that are missing and adds missing fields; it never deletes.

def F(fieldname, fieldtype, label=None, **kw):
    d = {"fieldname": fieldname, "fieldtype": fieldtype, "label": label or fieldname.replace("_", " ").title()}
    d.update(kw)
    return d

PERM = [{"role": "System Manager", "read": 1, "write": 1, "create": 1, "delete": 1}]

DOCTYPES = [
    {"name": "GEMS WA Settings", "issingle": 1, "fields": [
        F("master_switch", "Check", "Master switch (nothing sends while off)", default="0"),
        F("send_start", "Int", "Send from hour (IST)", default="9"),
        F("send_end", "Int", "Send until hour (IST)", default="19"),
        F("daily_cap", "Int", "Max journey messages per parent per day (0 = no limit)", default="1"),
        F("per_run", "Int", "Sends per 10-minute run (batch size, not a daily cap)", default="150"),
        F("cost_marketing", "Float", "Meta rate marketing (INR)", default="0.8631"),
        F("cost_utility", "Float", "Meta rate utility (INR)", default="0.115"),
        F("last_engine", "Datetime"),
        F("last_optout_scan", "Datetime"),
        F("engine_log", "Small Text"),
    ]},
    {"name": "GEMS WA Portal Access", "autoname": "field:login_id", "fields": [
        F("login_id", "Data", reqd=1, unique=1),
        F("label", "Data"),
        F("role", "Select", options="admin\nall\ncampus", default="campus"),
        F("scope", "Small Text", description="all, or a JSON list of CRM territories"),
        F("token", "Data"),
        F("sealed", "Long Text", description="token sealed to the hub login's public key"),
        F("enabled", "Check", default="1"),
        F("last_seen", "Datetime"),
    ]},
    {"name": "GEMS WA Journey", "autoname": "hash", "title_field": "title", "fields": [
        F("title", "Data", reqd=1),
        F("enabled", "Check", default="0"),
        F("trigger", "Select", options="lead_created\nlead_status\ndeal_status\ncall_not_answered\ninactive_days\nmanual"),
        F("trigger_value", "Data"),
        F("campuses", "Small Text", description="JSON list of territories; empty = all"),
        F("skip_sources", "Small Text", default='["Physical form"]'),
        F("goal_status", "Data"),
        F("steps", "Long Text"),
        F("last_enrol", "Datetime"),
        F("edited_by", "Data"),
        F("notes", "Small Text"),
    ]},
    {"name": "GEMS WA Journey Run", "autoname": "hash", "fields": [
        F("journey", "Link", options="GEMS WA Journey", in_list_view=1),
        F("lead", "Link", options="CRM Lead", in_list_view=1),
        F("phone", "Data"),
        F("campus", "Data"),
        F("pointer", "Data", default="0"),
        F("next_at", "Datetime"),
        F("status", "Select", options="Active\nGoal\nDone\nExited\nPaused\nFailed", default="Active", in_list_view=1),
        F("started_at", "Datetime"),
        F("step_started", "Datetime"),
        F("log", "Long Text"),
    ]},
    {"name": "GEMS WA Blast", "autoname": "hash", "title_field": "title", "fields": [
        F("title", "Data", reqd=1),
        F("template", "Link", options="WhatsApp Templates"),
        F("audience", "Long Text"),
        F("recipients", "Long Text"),
        F("scheduled_at", "Datetime"),
        F("status", "Select", options="Draft\nScheduled\nSending\nDone\nCancelled", default="Draft"),
        F("total", "Int"), F("sent", "Int"), F("failed", "Int"),
        F("created_by_login", "Data"),
    ]},
    {"name": "GEMS WA Opt Out", "autoname": "field:phone", "fields": [
        F("phone", "Data", reqd=1, unique=1),
        F("lead", "Link", options="CRM Lead"),
        F("reason", "Data"),
    ]},
]
