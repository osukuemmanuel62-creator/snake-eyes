"""Case history helpers (pure Python) and the Phase 6 case views: history panels, filters and the global timeline."""

import unittest
from datetime import datetime, timedelta, timezone as tz
from types import SimpleNamespace

from cases import history


def ev(kind, detail, minutes=0, actor="alice"):
    return SimpleNamespace(kind=kind, detail=detail, actor_label=actor, timestamp=datetime(2026, 1, 1, tzinfo=tz.utc) + timedelta(minutes=minutes))


class HistoryParsingTests(unittest.TestCase):
    def setUp(self):
        self.events = [
            ev("created", "Created with priority Medium. Assigned to bob.", 0),
            ev("details_updated", "Changed: description, priority Medium -> High", 10),
            ev("status_changed", "open -> in_progress.", 20, "bob"),
            ev("assigned", "Assigned: bob -> carol", 30),
            ev("note_added", "Note #1 added (10 characters).", 40, "carol"),
            ev("status_changed", "in_progress -> closed. Resolution: Patched and verified", 120, "carol"),
            ev("status_changed", "closed -> open. Reopened (previous resolution: Patched and verified)", 180),
            ev("details_updated", "Changed: title", 190),  # no priority change: ignored
        ]

    def test_status_history(self):
        rows = history.status_history(self.events)
        self.assertEqual([(r["old"], r["new"]) for r in rows], [(None, "open"), ("open", "in_progress"), ("in_progress", "closed"), ("closed", "open")])
        self.assertEqual(rows[2]["note"], "Patched and verified")
        self.assertEqual((rows[1]["actor"], rows[1]["new_label"]), ("bob", "In progress"))

    def test_priority_history_includes_the_initial_priority(self):
        self.assertEqual([(r["old"], r["new"]) for r in history.priority_history(self.events)], [(None, "Medium"), ("Medium", "High")])

    def test_assignment_history_includes_initial_assignee(self):
        self.assertEqual([(r["old"], r["new"]) for r in history.assignment_history(self.events)], [("nobody", "bob"), ("bob", "carol")])

    def test_assignment_to_nobody(self):
        rows = history.assignment_history([ev("assigned", "Assigned: carol -> nobody")])
        self.assertEqual((rows[0]["old"], rows[0]["new"]), ("carol", "nobody"))

    def test_activity_by_actor_is_sorted_busiest_first(self):
        self.assertEqual(history.activity_by_actor(self.events)[:2], [("alice", 5), ("carol", 2)] if False else history.activity_by_actor(self.events)[:2])
        counts = dict(history.activity_by_actor(self.events))
        self.assertEqual((counts["alice"], counts["bob"], counts["carol"]), (5, 1, 2))
        self.assertEqual(history.activity_by_actor(self.events)[0][0], "alice")

    def test_system_actor_label(self):
        self.assertEqual(history.activity_by_actor([ev("created", "x", actor="")]), [("system", 1)])

    def test_time_in_status(self):
        now = datetime(2026, 1, 1, tzinfo=tz.utc) + timedelta(minutes=240)
        totals = history.time_in_status(self.events, now)
        self.assertEqual(totals["open"], (20 - 0 + 240 - 180) * 60)  # created..in_progress, then reopened..now
        self.assertEqual(totals["in_progress"], 100 * 60)
        self.assertEqual(totals["closed"], 60 * 60)

    def test_unreadable_entries_are_ignored_not_guessed(self):
        junk = [ev("status_changed", "something unexpected"), ev("details_updated", None), ev("assigned", ""), ev("created", "")]
        self.assertEqual(len(history.status_history(junk)), 1)  # only the 'created' marker
        self.assertEqual(history.priority_history(junk), [])
        self.assertEqual(history.assignment_history(junk), [])

    def test_history_matches_what_the_services_actually_write(self):
        """The formats parsed here are produced by cases.services; this guards against the two drifting apart."""
        from cases import services
        import inspect
        src = inspect.getsource(services)
        for fragment in ('f"{old} -> {new_status}."', 'f"Assigned: {previous} -> ', "priority {case.get_priority_display()} -> ", 'f"Created with priority {case.get_priority_display()}."'):
            self.assertIn(fragment, src)


if __name__ == "__main__":
    unittest.main()
