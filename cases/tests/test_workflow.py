"""Unit tests for case workflow rules (no Django)."""

import unittest

from cases.workflow import ACTIVE, STATUSES, WorkflowError, check_transition, is_editable


class WorkflowTests(unittest.TestCase):
    def test_active_statuses_move_freely_between_each_other(self):
        for old in ACTIVE:
            for new in ACTIVE:
                if old != new:
                    check_transition(old, new)  # must not raise

    def test_closing_requires_a_resolution(self):
        for old in ACTIVE:
            with self.assertRaisesRegex(WorkflowError, "resolution"):
                check_transition(old, "closed")
            with self.assertRaisesRegex(WorkflowError, "resolution"):
                check_transition(old, "closed", "   ")
            check_transition(old, "closed", "Remediated and verified.")

    def test_closed_case_can_only_be_reopened(self):
        check_transition("closed", "open")
        for new in ("in_progress", "in_review"):
            with self.assertRaisesRegex(WorkflowError, "reopened"):
                check_transition("closed", new)

    def test_no_change_and_unknown_statuses_are_rejected(self):
        with self.assertRaisesRegex(WorkflowError, "already"):
            check_transition("open", "open")
        for old, new in (("open", "bogus"), ("bogus", "open"), ("", "")):
            with self.assertRaises(WorkflowError):
                check_transition(old, new)

    def test_editable(self):
        self.assertTrue(all(is_editable(s) for s in ACTIVE))
        self.assertFalse(is_editable("closed"))
        self.assertEqual(set(STATUSES), set(ACTIVE) | {"closed"})


if __name__ == "__main__":
    unittest.main()
