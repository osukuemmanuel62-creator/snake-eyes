# Rolling Phase 7 back

## Switch it off without removing anything (fastest)

Set `SNAKEEYES_PUBLIC_REGISTRATION=False` (locally in `.env`, on Render in the Environment tab) and restart. The sign-up link and pages close. Existing accounts, including ones created through sign-up, keep working.

## Remove the code (local)

```cmd
cd C:\path\to\snake-eyes
git checkout main
git branch -D phase7-registration
```

If you did not use git, copy back `snakeeyes\settings.py.phase6.bak` and `snakeeyes\urls.py.phase6.bak` over `settings.py` and `urls.py`, and restore the five replaced files from your backup copy.

## Database

The two new tables (`registration_registrationprofile`, `registration_emailotp`) are separate. They can stay: nothing else uses them, and the older code ignores them. To remove them cleanly **before** removing the code:

```cmd
python manage.py migrate registration zero
```

This deletes only registration status and codes. It does not delete any user. Accounts created through sign-up remain as ordinary users; deactivate any you do not want in User Management.

To restore everything exactly, use your pre-change copy: `copy db.sqlite3.before-phase7 db.sqlite3` with the server stopped. On Render, use your PostgreSQL backup or point-in-time restore instead; **do not** run anything against production data to test.
