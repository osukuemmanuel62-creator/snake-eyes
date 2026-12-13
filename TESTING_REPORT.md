# Phase 6 testing report

Environment where tests ran: Linux, Python 3.13, Django 6.1.4, SQLite, reportlab 5.0.1. **They did not run on Windows 11.** Please run the suite on your machine (`INTEGRATION.md`, step 6).

## What was run and the result

| Check | Result |
|---|---|
| `python manage.py check` | No issues |
| `python manage.py makemigrations --check --dry-run` | No changes detected (no existing model changed) |
| `python manage.py migrate` on a fresh SQLite database (all apps, including the three new migrations) | Applied without error |
| Full suite, `SNAKEEYES_LAB_TESTS=1 python manage.py test` | **632 tests, all passed** (436 existing Phase 1-5 tests plus 196 new) |
| Backup command `python manage.py backup_db` on a real migrated SQLite file | Created a backup file with a SHA-256 |
| All new and existing main pages requested as an administrator on that migrated database | All returned HTTP 200 |
| Dashboard opened in headless Chromium against the dev server | Rendered, charts drawn, no browser console errors |
| PDFs for a case, a security-posture and an audit report rendered to images and read | Layout and content as expected |

The two `RuntimeError` lines in the test output are deliberate failure-path tests.

## What the new tests cover

- **Backups** (46): validation of good and bad files, backup creation, history, admin-only access, restore preparation without touching the live database, audit entries.
- **Notifications** (33): each trigger, unread counts, mark read, per-user isolation, safe redirects, failure of a notification never breaking the action.
- **Threat Intelligence** (in 40 together with System Activity): create, edit, status, assets, notes, case links, update history, roles, validation.
- **System Activity**: admin-only, investigators cannot see backup events, filters.
- **Search** (22): every module, role rules, input limits, special characters, output escaping.
- **Case history and timeline**: history parsing, history panels, new list filters, timeline filters, pagination, escaping, unchanged existing URLs.
- **PDF reports** (16): all three report kinds, content read back from the PDF, role access (same as JSON), audit entry, failure handling, hostile and non-Latin text.
- **Dashboard and navigation**: each role, role-based menu, protected URLs, empty states.

## Bugs found and fixed while testing

Phase 5 (never run before): oversized-upload message missing; bare-number network conversation search; two test expectations. Phase 6: the audit report crashed on Phase 6 audit events (fixed in `reports/builders.py`); network search could not find an import by its own ID (`NA-00001`).

## Not tested, so not claimed

- Windows 11 itself (paths use `pathlib` and read-only SQLite URIs built with `Path.as_uri()`, but this was not run on Windows).
- PostgreSQL. Backup and restore are SQLite only.
- reportlab versions other than 5.0.1; browsers other than headless Chromium; mobile devices (the layout is responsive CSS, but only a desktop-width screenshot was viewed).
- The final manual file swap that completes a restore (the page only gives instructions; it was not executed).
- Backups of very large databases, and PDFs of very large cases (output is capped, but performance was not measured).
- Evidence files on disk are not part of a database backup.
- Sign-in, roles and the Phase 1-5 modules are covered by the 436 existing tests passing, not by separate manual testing.
