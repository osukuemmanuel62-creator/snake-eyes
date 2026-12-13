# Snake Eyes Phase 7 - public registration, email OTP and account activation

Add-on for the existing project (Phase 6, version 0.2.0). Read `INTEGRATION.md` first, then `RENDER_DEPLOYMENT.md` when you deploy, and `ROLLBACK.md` if you need to undo it.

## How it works

1. A visitor opens **Create an account** (link on the login page) and enters username, first name, last name, email, password and confirmation. Django's password validators apply.
2. The account is created **inactive**, with the role **Read-only reviewer**. The role is fixed in code; the form has no role field and anything a browser sends for a role is ignored.
3. A random 6-digit code is emailed. It expires after 10 minutes, works once, and only a keyed hash (HMAC-SHA256 with your `SECRET_KEY` and a per-code salt) is stored.
4. The visitor enters email and code. If correct, the account becomes active automatically. No administrator approval is needed. The visitor then signs in normally.
5. Until then, sign-in is refused. A person who knows the right password is told to verify; anyone else sees the usual generic "incorrect username or password".

## Limits and protections

| Protection | Setting |
|---|---|
| Wrong guesses per code | 5, then that code is dead |
| Wrong guesses per account | 10 across codes, then 15-minute lock |
| Resending | 1 per minute, 5 per hour, per account (stored in the database) |
| Per network address | 10 registrations/hour, 30 verifications/15 min, 10 resends/hour (cache) |
| Code lifetime | 10 minutes (`REGISTRATION_OTP_TTL_MINUTES`) |

- **No account enumeration for email:** registering with an address that is already used creates nothing, shows the same screen, and emails the address owner a notice (at most once an hour). Verify and resend give the same answer whether or not the address exists. A taken **username** is reported, as on most sites.
- Passwords, codes and email addresses are never logged or written to the audit log.
- Administrators see registration state in **User Management** (filter by account type), can **Deactivate** an account (not themselves, not the last active administrator), and can still edit roles and create users as before. Deactivating or enabling a pending account stops a later code from changing the decision.
- New audit events appear under "Public registration" in the audit pages.
- Existing accounts have no registration record and are completely unaffected.

## Settings

All from environment variables. See `.env.example`. Nothing secret is in the code.

## Things to know

- **Open sign-up gives anyone with the link read access to your data** (see `RENDER_DEPLOYMENT.md`). It is therefore off in production until you set `SNAKEEYES_PUBLIC_REGISTRATION=True`.
- In production without `EMAIL_HOST`, registration stays closed, so codes never reach server logs.
- The pages use the existing Snake Eyes look (dark with cyan accents), not gold, so they match the rest of the application.
- Phase 7 uses Django 6.1's `MAILERS` email setting if your project already uses it (yours did), and the older `EMAIL_*` settings otherwise.
