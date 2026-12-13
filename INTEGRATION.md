# Snake Eyes Phase 6 - integration guide (Windows 11, PowerShell)

This is an **add-on**. It is not a replacement project. Do not start again and do not create a new Django project. Your `db.sqlite3`, users and administrator accounts stay exactly as they are.

## 1. Back up first

Close the development server (Ctrl+C), then in your existing project folder (the one with `manage.py`):

```powershell
Copy-Item db.sqlite3 db.sqlite3.before-phase6
Copy-Item -Recurse . ..\snakeeyes_before_phase6
```

## 2. Copy the files

Unzip this add-on anywhere. Copy **everything inside** the `snakeeyes_phase6_addon` folder into your project root and accept "merge" and "replace" when Windows asks. For example:

```powershell
Copy-Item -Recurse -Force C:\path\to\snakeeyes_phase6_addon\* C:\path\to\your\snakeeyes_project\
```

The files that will be **replaced** (they are small Phase 1-5 files with Phase 6 additions) and the files that are **new** are listed in `CHANGED_FILES.md`. If you changed any of the replaced files yourself, compare them first.

The add-on does not contain `db.sqlite3`, `.env`, your virtual environment, or any migration for your existing apps.

## 3. Install the one new dependency

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

This adds `reportlab` (PDF reports). It was tested with reportlab 5.0.1. Nothing else new is required.

## 4. Check, then migrate

```powershell
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py migrate
```

- `makemigrations --check` should say **No changes detected**. Phase 6 changes no existing model.
- `migrate` creates only the new tables for `notifications`, `threats` and `backups`. It never drops or resets existing data.
- The `threats` migration depends on `cases.0001_initial`. If your own cases migration has a different name, open `threats/migrations/0001_initial.py` and change the `("cases", "0001_initial")` line to your cases migration name (see `cases/migrations/`). If Django reports "No changes detected" for the new apps instead of creating tables, run `python manage.py makemigrations notifications threats backups` and then `migrate`.

## 5. Module list

Nothing to do. `migrate` automatically adds the six new modules to the Module overview on the dashboard (Snake Eyes seeds its module list after every migration). Existing modules keep their current settings.

## 6. Run the tests

```powershell
$env:SNAKEEYES_LAB_TESTS = "1"
python manage.py test
```

On the machine where this was built, 632 tests passed. Please run it on yours and tell me about any failure.

## 7. Start the server

```powershell
python manage.py runserver
```

Sign in with your existing account. Administrators also see **System Activity** and **Backup and Recovery** in the sidebar.

## Settings you may want (all optional)

Add to `.env` or set in PowerShell:

| Name | Default | Meaning |
|---|---|---|
| `BACKUP_ROOT` | `<project>\backups` | Where database backups are stored. Keep it outside your repository and ideally on another drive. |

`BACKUP_MAX_UPLOAD_BYTES` (500 MB) and `BACKUP_KEEP_DEFAULT` (14) are in `snakeeyes/settings.py`.

## How restore works (important)

Restore **never overwrites your live database**. An administrator uploads or picks a backup, Snake Eyes validates it (valid SQLite file, integrity check, required tables, schema version), and then prepares a checked copy in `backups\restore\`. The page then shows the exact PowerShell steps to stop the server and swap the file yourself. Nothing is replaced automatically.

## Limits

- Backups cover the **database only**. Uploaded evidence files are not inside the database; copy your evidence folder separately.
- Backup and restore support SQLite. If you use PostgreSQL, use `pg_dump` and `pg_restore`.

## Rolling back

Stop the server, restore `db.sqlite3.before-phase6` and your folder copy. The new tables are separate, so older code ignores them.
