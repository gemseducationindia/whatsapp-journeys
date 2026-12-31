# GEMS WhatsApp Journeys

Our own Gallabox-style tool for automated WhatsApp journeys, linked to the GEMS Frappe CRM.

- `prototype/index.html`: clickable prototype on sample data (31 Dec 2026). Sends nothing and reads no live data.

Status: prototype only. Nothing is live.

## Live portal (CRM)

- URL: https://gemseducation.m.frappe.cloud/whatsapp (not linked from the Reports Hub).
- Sign in with a Reports Hub login. Admin logins: everything incl. Settings. "All campuses" logins: everything but Settings. School logins: own campuses only; their broadcasts stay Draft until an admin/all login schedules them. Counsellor logins: no access.
- How it works: `portal/` is a CRM Web Page; it calls the guest API Server Script `gems_waj` (`crm/scripts/api.py`) with a portal token that is sealed to each hub login's public key (`GEMS WA Portal Access`).
- Engine: Server Script `crm/scripts/engine.py`, cron `*/10 9-18 * * *` (every 10 min, 9 am-7 pm IST). Nothing sends while the master switch (Settings) is off. No daily total cap; per parent max 1 journey message a day (setting).
- Deploy: `python3 crm/deploy.py plan` then `apply` (needs FRAPPE_API_KEY/SECRET). Never deletes; re-run after a hub login is added.
