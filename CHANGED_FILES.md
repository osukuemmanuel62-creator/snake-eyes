# Changed and new files (Phase 5 -> Phase 6)

Paths are relative to your project root (the folder that contains `manage.py`).

## Modified existing files (copy over your current copy)

Each of these is a Phase 1-5 file that received a small Phase 6 addition. If you edited any of them yourself, compare before overwriting.

- `.gitignore`
- `audit/models.py`
- `audit/urls.py`
- `audit/views.py`
- `cases/services.py`
- `cases/templates/cases/detail.html`
- `cases/templates/cases/list.html`
- `cases/urls.py`
- `cases/views.py`
- `core/navigation.py`
- `core/phases.py`
- `core/seed.py`
- `core/templates/base.html`
- `core/templates/core/dashboard.html`
- `core/templates/core/partials/topbar.html`
- `core/templatetags/se_tags.py`
- `core/tests.py`
- `core/views.py`
- `forensics/upload.py`
- `forensics/views.py`
- `network_analysis/tests/test_views.py`
- `network_analysis/views.py`
- `reports/builders.py`
- `reports/services.py`
- `reports/templates/reports/home.html`
- `reports/templates/reports/report_base.html`
- `reports/urls.py`
- `reports/views.py`
- `requirements.txt`
- `scanner/tests/test_views.py`
- `snakeeyes/settings.py`
- `snakeeyes/urls.py`

Some of the modified files are **Phase 5 bug fixes**, not Phase 6 features. They were found when the test suite was run:

- `forensics/upload.py` and `forensics/views.py`: an upload over the size limit now reliably shows the 'too large' message.
- `network_analysis/views.py`: a conversation search for a bare number (for example `23`) now matches ports only.
- `scanner/tests/test_views.py` and `network_analysis/tests/test_views.py`: two test expectations corrected to match the real behaviour.
- `reports/builders.py`: the audit report no longer crashes on Phase 6 audit events (found by the new tests).

## New files and folders

- `audit/activity.py`
- `audit/templates/audit/activity.html`
- `audit/tests_phase6.py`
- `backups/` (new application)
    - `backups/__init__.py`
    - `backups/apps.py`
    - `backups/forms.py`
    - `backups/management/__init__.py`
    - `backups/management/commands/__init__.py`
    - `backups/management/commands/backup_db.py`
    - `backups/migrations/0001_initial.py`
    - `backups/migrations/__init__.py`
    - `backups/models.py`
    - `backups/services.py`
    - `backups/templates/backups/detail.html`
    - `backups/templates/backups/list.html`
    - `backups/tests/__init__.py`
    - `backups/tests/support.py`
    - `backups/tests/test_validate.py`
    - `backups/tests/test_views.py`
    - `backups/urls.py`
    - `backups/validate.py`
    - `backups/views.py`
- `cases/history.py`
- `cases/templates/cases/partials/history.html`
- `cases/templates/cases/timeline.html`
- `cases/tests/test_history.py`
- `cases/tests/test_phase6_views.py`
- `core/charts.py`
- `core/dashboard_data.py`
- `core/templates/core/partials/chart.html`
- `core/templates/core/partials/chart_table.html`
- `core/templates/core/partials/ops_dashboard.html`
- `core/tests_phase6.py`
- `core/testsupport.py`
- `notifications/` (new application)
    - `notifications/__init__.py`
    - `notifications/apps.py`
    - `notifications/context_processors.py`
    - `notifications/hooks.py`
    - `notifications/migrations/0001_initial.py`
    - `notifications/migrations/__init__.py`
    - `notifications/models.py`
    - `notifications/services.py`
    - `notifications/templates/notifications/list.html`
    - `notifications/tests/__init__.py`
    - `notifications/tests/test_notifications.py`
    - `notifications/urls.py`
    - `notifications/views.py`
- `reports/pdf.py`
- `reports/summary.py`
- `reports/tests/test_pdf.py`
- `search/` (new application)
    - `search/__init__.py`
    - `search/apps.py`
    - `search/services.py`
    - `search/templates/search/results.html`
    - `search/tests/__init__.py`
    - `search/tests/test_search.py`
    - `search/urls.py`
    - `search/views.py`
- `static/css/phase6.css`
- `static/js/charts.js`
- `threats/` (new application)
    - `threats/__init__.py`
    - `threats/apps.py`
    - `threats/forms.py`
    - `threats/migrations/0001_initial.py`
    - `threats/migrations/__init__.py`
    - `threats/models.py`
    - `threats/services.py`
    - `threats/templates/threats/detail.html`
    - `threats/templates/threats/form.html`
    - `threats/templates/threats/list.html`
    - `threats/tests/__init__.py`
    - `threats/tests/test_threats.py`
    - `threats/urls.py`
    - `threats/views.py`

## Not changed

No existing model was changed, so **no migration is created for any existing app**. Your `db.sqlite3`, users and administrator accounts are untouched. No existing URL was removed or renamed.
