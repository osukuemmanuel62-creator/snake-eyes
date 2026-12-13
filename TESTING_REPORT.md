# Phase 7 testing report

Where it ran: Linux sandbox, Python 3.13, Django 6.1.4, SQLite. **Not run on Windows 11, not run against PostgreSQL, not run on Render.**

## Results

| Check | Result |
|---|---|
| `manage.py check` | No issues |
| `makemigrations --check --dry-run` | No changes detected (after generating the one new migration) |
| `migrate` on a fresh database | `registration.0001_initial` applied |
| Full suite, `SNAKEEYES_LAB_TESTS=1 python manage.py test` | **695 tests, all passed** (632 from Phases 1-6 plus 63 new) |
| After later template edits, `registration`, `accounts` and `core` re-run | 111 tests, all passed |
| Real browser run (headless Chromium, desktop and mobile widths) on a fresh database with the dev server | Registered, saw the unverified-login message, entered the code printed in the terminal, account activated, signed in as a reviewer; administrator list showed the statuses. No browser console errors |
| `scripts/apply_phase7.py` on unmodified copies of settings.py and urls.py, run twice | Patched once, then "unchanged" |

## What the 63 new tests cover

Valid registration; duplicate usernames and emails (identical response, notice email, no code in the notice); weak, common, numeric, similar and mismatched passwords; field validation; honeypot; rate limits; role and privilege fields posted by the browser being ignored; OTP delivery and format; hash-only storage; correct, wrong, expired and reused codes; per-code and per-account attempt limits and lock; resend, cooldown and hourly cap; no leakage about other addresses; unverified, blocked and deactivated login; existing administrator and investigator access; existing login throttle; sign-up link visibility; closed registration and production without a mail server; administrator list, filters, deactivate rules, sessions ended on deactivation; audit entries; nothing sensitive in logs or audit; purge command; environment settings (SMTP, development console, both email-setting styles).

## Not tested, so not claimed

- **Real email delivery.** No SMTP provider or inbox was used. Tests use Django's in-memory mail backend, and the dev run printed the code to the console.
- Windows 11, PostgreSQL, Render, and behaviour behind Render's proxy (`REGISTRATION_TRUST_FORWARDED_FOR`).
- Rate limits across several worker processes (the per-IP limits use the process cache).
- Other browsers and real phones.
- Two sign-ups racing on the same email at the same instant. A unique database key and a handler for that case exist, but no test exercises the race.
- Whether an alternative SMTP port (such as 2525) works from a free Render service.

## Bugs found while testing

None in Phases 1-6. Two Phase 7 issues were found and fixed during development: Django 6.1 refuses old `EMAIL_*` settings when `MAILERS` is defined (your project defines it), and the user-management table hid the Deactivate button at normal widths.
