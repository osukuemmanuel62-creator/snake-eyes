# Phase 7 changed and new files

## Not shipped, changed by `scripts/apply_phase7.py`

- `snakeeyes/settings.py`: one line appended (calls `registration.settings_phase7.apply`; adds the app, email settings read from environment variables, registration limits).
- `snakeeyes/urls.py`: one line appended (`/accounts/register/...` and `/accounts/users/<id>/deactivate/`).

Both get a `.phase6.bak` copy first. No existing URL changed.

## Modified (replace your copy; check with `git diff`)

- `accounts/forms.py`: the login form tells an unverified user (correct password only) to verify.
- `accounts/views.py`: login page knows whether to show the sign-up link; user list filter and `select_related`; user edit keeps registration state consistent.
- `accounts/templates/accounts/login.html`: sign-up link and verification links.
- `accounts/templates/accounts/user_list.html`: account-type filter, registration status, Deactivate button.
- `.env.example`: placeholder Phase 7 variables only.

## New

- `registration/` (new application): `models.py`, `services.py`, `forms.py`, `views.py`, `urls.py`, `throttle.py`, `settings_phase7.py`, `audit_labels.py`, `apps.py`, `migrations/0001_initial.py`, `management/commands/purge_unverified.py`, `templates/registration/*` (register, verify, resend, activated, closed, email texts), `tests/test_registration.py`.
- `scripts/apply_phase7.py`
- `static/css/registration.css`

## Database

One new migration, `registration.0001_initial`, adding `registration_registrationprofile` and `registration_emailotp`. No existing model or table changes, no migration for any existing app. `requirements.txt` is unchanged.
