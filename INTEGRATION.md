# Snake Eyes Phase 7 - install guide (Windows 11, Command Prompt)

This is an **add-on** for your existing project. Do not create a new project. Your `db.sqlite3`, users and passwords are not touched, and **no existing table is changed** (Phase 7 only adds two new tables).

I did not ship `snakeeyes/settings.py` or `snakeeyes/urls.py`. Your copy on GitHub and Render may contain deployment changes I cannot see, and replacing them could break that. Instead, `scripts\apply_phase7.py` appends one line to each file (and saves a `.phase6.bak` copy first).

## 1. Back up and make a branch

```cmd
cd C:\path\to\snake-eyes
copy db.sqlite3 db.sqlite3.before-phase7
git status
git checkout -b phase7-registration
```

`git status` should be clean first. Do not push or deploy until you have tested locally.

## 2. Copy the add-on files

Unzip the add-on, then copy its contents over your project (answer yes if asked to overwrite):

```cmd
xcopy "C:\path\to\snakeeyes_phase7_addon" . /E /Y /I
```

Files that already exist in your project and will be **replaced**: `accounts\forms.py`, `accounts\views.py`, `accounts\templates\accounts\login.html`, `accounts\templates\accounts\user_list.html`, `.env.example`. After copying, run `git diff` to see exactly what changed in those files and confirm nothing of yours was lost. They are listed in `CHANGED_FILES.md`.

## 3. Hook it in (two lines)

```cmd
.venv\Scripts\activate.bat
python scripts\apply_phase7.py
```

It should print `patched snakeeyes/settings.py` and `patched snakeeyes/urls.py`. Running it again prints `unchanged`. If it prints `STOPPED`, add the lines it names by hand (they are at the top of `scripts\apply_phase7.py`).

## 4. Dependencies

Phase 7 needs **no new packages**. `pip install -r requirements.txt` changes nothing.

## 5. Check and migrate

```cmd
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate
```

`makemigrations --check` should say `No changes detected`. `migrate` should apply only `registration.0001_initial`. It adds two tables and touches no existing data.

## 6. Run the tests

```cmd
set SNAKEEYES_LAB_TESTS=1
python manage.py test
```

## 7. Try it locally (development email)

With `DJANGO_DEBUG=True` in your `.env` and no `EMAIL_HOST`, the verification code is **printed in the terminal that runs the server** instead of being emailed.

```cmd
python manage.py runserver
```

Open `http://127.0.0.1:8000/accounts/login/`, click **Create an account**, register, copy the 6-digit code from the terminal, and enter it on the verify page.

## 8. Try real email locally (optional)

Add to your `.env` (never to git):

```
EMAIL_HOST=smtp.your-provider.example
EMAIL_PORT=587
EMAIL_HOST_USER=your-username
EMAIL_HOST_PASSWORD=your-password-or-api-key
EMAIL_USE_TLS=True
DEFAULT_FROM_EMAIL=Snake Eyes <no-reply@your-domain.example>
```

Restart the server, register with an address you own, and confirm the email arrives. **I could not test delivery with a real provider.** Only the code path is tested (with Django's in-memory mail backend and a mocked failure).

## Everyday admin commands

```cmd
python manage.py purge_unverified --days 7 --dry-run
python manage.py purge_unverified --days 7
```

Deletes sign-ups that never verified (never signed in, not staff) and are older than 7 days. Verified accounts and accounts you created are never touched.
