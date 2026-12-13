"""Helpers for building small SQLite files that look like a Snake Eyes database."""

import sqlite3


def make_db(path, *, tables=("django_migrations", "accounts_user", "audit_auditevent"), users=1, migrations=(("accounts", "0001_initial"), ("audit", "0001_initial")),
            usernames=None):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE django_migrations (id INTEGER PRIMARY KEY, app TEXT, name TEXT)")
    conn.execute("CREATE TABLE accounts_user (id INTEGER PRIMARY KEY, username TEXT)")
    conn.execute("CREATE TABLE audit_auditevent (id INTEGER PRIMARY KEY)")
    for t in {"django_migrations", "accounts_user", "audit_auditevent"} - set(tables):
        conn.execute(f"DROP TABLE {t}")
    if "django_migrations" in tables:
        for app, name in migrations:
            conn.execute("INSERT INTO django_migrations (app, name) VALUES (?, ?)", (app, name))
    if "accounts_user" in tables:
        for name in (usernames or [f"u{i}" for i in range(users)]):
            conn.execute("INSERT INTO accounts_user (username) VALUES (?)", (name,))
    conn.commit()
    conn.close()
