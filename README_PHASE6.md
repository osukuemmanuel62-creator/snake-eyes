# Snake Eyes Phase 6 - Security operations (version 0.2.0)

Add-on for an existing Snake Eyes project (Phases 1-5). **Read `INTEGRATION.md` first.**

## What is new

| Area | Where | Who |
|---|---|---|
| Operations dashboard: stat cards, interactive charts (with a "view as table" for each), recent activity, alerts | `/` | all roles |
| Threat Intelligence Centre: threats, severity, assets, notes, status, links to cases, update history (defensive records only) | `/threats/` | read: all, write: investigators and administrators |
| Case history on each case: status, priority and assignment history, investigator activity, time per status, links to threats and reports | `/cases/<id>/` | all roles |
| Case Timeline: chronological activity across all cases with filters; new case-list filters (dates, linked items, overdue remediation) | `/cases/timeline/` | all roles |
| PDF reports: branded, report ID, date, investigator, executive summary, findings, recommendations, evidence references, case history | PDF button on report pages | same access as the existing HTML and JSON downloads |
| Notifications: case assigned or updated, evidence attached, report generated; unread count and history | bell icon, `/notifications/` | each user sees their own |
| Global search across cases, scans, forensics, evidence vault, network, threats, reports | search box, `/search/` | results respect roles (audit-log reports are hidden from reviewers) |
| System Activity: sign-ins, admin changes, case, report and evidence activity | `/audit/activity/` | administrators only |
| Backup and Recovery: database backup, history, validation, restore preparation | `/backups/` | administrators only |

Command line backup: `python manage.py backup_db`.

## Not changed

Authentication, roles and permissions, all existing URLs, and all existing models. Phase 6 adds new applications (`notifications`, `threats`, `backups`, `search`) and small additions to existing ones.
