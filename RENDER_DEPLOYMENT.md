# Deploying Phase 7 to Render (do this only after local testing)

Nothing here was done for you: I did not deploy and did not push to GitHub.

## Before you deploy: decide on open sign-up

Anyone who registers becomes a **read-only reviewer**. In the current Snake Eyes, a reviewer can open and read: the scanner pages, scan history and targets, the Evidence Vault, network analysis, all cases and the case timeline, threat intelligence, reports, and global search results for all of them. It cannot create or change records, see the audit log, user management, system activity or backups.

If your production data is real, anyone with your link can read it. Phase 7 therefore ships with registration **off in production** until you switch it on. Consider whether you want that, or whether reviewers should see less (that would be a change to the existing role design, which I did not make).

## 1. Email provider

- Render **free** web services block outbound SMTP on ports 25, 465 and 587 ([Render changelog](https://render.com/changelog/free-web-services-will-no-longer-allow-outbound-traffic-to-smtp-ports)). Use a paid instance, or an SMTP provider that accepts another port (many accept 2525), and set `EMAIL_PORT` to it. I have not tested any provider.
- Create an SMTP user or API key at your provider, and verify your sending address or domain there.

## 2. Environment variables (Render dashboard, Environment tab)

| Variable | Value |
|---|---|
| `EMAIL_HOST` | your provider's SMTP host |
| `EMAIL_PORT` | `587` (or `2525` on a free instance) |
| `EMAIL_HOST_USER` | SMTP username |
| `EMAIL_HOST_PASSWORD` | SMTP password or API key (mark as secret) |
| `EMAIL_USE_TLS` | `True` |
| `DEFAULT_FROM_EMAIL` | `Snake Eyes <no-reply@your-verified-domain>` |
| `REGISTRATION_TRUST_FORWARDED_FOR` | `True` (Render puts a proxy in front, so this makes rate limits use the visitor's address) |
| `SNAKEEYES_PUBLIC_REGISTRATION` | `True` to open sign-up, `False` to keep it closed |

Leave your existing variables (`DJANGO_SECRET_KEY`, database, allowed hosts) as they are.

## 3. Deploy

1. Commit the Phase 7 files on your branch. Do **not** commit `.env`, `db.sqlite3`, or the `*.phase6.bak` files.
2. Merge and push when you are happy. Render builds as usual.
3. Make sure your build or pre-deploy step runs `python manage.py migrate`. It will add two empty tables and change nothing else.
4. Open `/accounts/login/`. The **Create an account** link appears only when sign-up is on and email is configured.
5. Register with your own address, check that the email arrives, enter the code, then sign in.
6. As an administrator, open User Management and confirm the new account shows as a verified reviewer.

## Notes

- If `EMAIL_HOST` is missing in production, registration stays closed. Codes are never printed to the Render logs.
- Rate limits per IP use the web process's memory cache, so with several workers each has its own count. The limits that protect individual accounts (code guesses and resends) are stored in the database and do hold.
- Verification links are not used, only 6-digit codes.
