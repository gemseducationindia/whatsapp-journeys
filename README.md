# GEMS WhatsApp journeys

Gallabox-style WhatsApp portal for GEMS admissions: dashboard, inbox, contacts, WhatsApp blast (CRM leads or an uploaded list), journeys, templates, admin Usage log (who did what, IP, place).

- Page: https://gemseducationindia.github.io/whatsapp-journeys/ (GitHub Pages, branch main). Sign in with Reports Hub logins. Nothing is hosted on the CRM.
- Engine: `wa.py` in GitHub Actions. `wa.yml` (every 10 min, 9 am-7 pm IST, started by a CRM timer once approved) reads the CRM, runs journeys and broadcasts, publishes the page data. `wa-cmd.yml` applies a change made on the page.
- Data: `wa-state` branch (encrypted state), `wa-data` branch (`data.json`, sealed per hub login: admin and all-campus logins see everything, school logins their campuses only, counsellor logins nothing).
- Safety: master switch OFF by default, so journeys and broadcasts send nothing until an admin turns it on.
- Secrets: `CRM_TOKEN` (CRM API key:secret; the engine's own keys are derived from it), optional `META_WA_TOKEN`. Changes from the page need a fine-grained GitHub token (Actions write on this repo), pasted once by an admin in Settings.
- `prototype/`: the first sample-data mock-up.
