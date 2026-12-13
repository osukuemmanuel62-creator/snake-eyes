"""Unit tests for tamper-evident report snapshots (no Django)."""

import datetime
import unittest

from reports.snapshot import SnapshotError, canonical_json, digest, normalize, verify

DATA = {"b": [1, 2.5, None, True], "a": {"z": "é", "y": "x"}, "title": "Report"}


class SnapshotTests(unittest.TestCase):
    def test_hash_is_independent_of_key_order(self):
        self.assertEqual(digest(DATA), digest({"title": "Report", "a": {"y": "x", "z": "é"}, "b": [1, 2.5, None, True]}))

    def test_any_change_changes_the_hash(self):
        base = digest(DATA)
        for change in ({**DATA, "title": "report"}, {**DATA, "b": [1, 2.5, None, False]}, {**DATA, "extra": 1}, {"a": DATA["a"], "b": DATA["b"]}):
            self.assertNotEqual(digest(change), base)

    def test_verify(self):
        stored = digest(DATA)
        self.assertTrue(verify(DATA, stored))
        tampered = {**DATA, "title": "Tampered"}
        self.assertFalse(verify(tampered, stored))
        self.assertFalse(verify(DATA, "0" * 64))

    def test_normalize_gives_a_stable_roundtrip(self):
        value = normalize(DATA)
        self.assertEqual(value, DATA)
        self.assertEqual(digest(value), digest(DATA))
        self.assertEqual(normalize(normalize(DATA)), value)

    def test_unrepresentable_values_are_refused(self):
        for bad in ({"d": datetime.datetime(2026, 1, 1)}, {"s": {1, 2}}, {"n": float("nan")}, {"i": float("inf")}, {"o": object()}):
            with self.assertRaises(SnapshotError):
                normalize(bad)

    def test_non_ascii_is_canonical_and_survives_a_json_roundtrip(self):
        text = canonical_json({"name": "naïve ✓"})
        self.assertTrue(text.isascii())
        import json

        self.assertEqual(digest(json.loads(text)), digest({"name": "naïve ✓"}))

    def test_verify_never_raises_on_garbage(self):
        self.assertFalse(verify({"x": {1, 2}}, "abc"))


class VerifyScriptTests(unittest.TestCase):
    """The standalone verifier must agree with the application's own hashing."""

    def run_script(self, document):
        import json, subprocess, sys, tempfile
        from pathlib import Path

        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.json"
            path.write_text(json.dumps(document, ensure_ascii=False) if isinstance(document, dict) else document, encoding="utf-8")
            return subprocess.run([sys.executable, str(root / "scripts" / "verify_report.py"), str(path)], capture_output=True, text=True).returncode

    def test_matches_application_hash_and_detects_changes(self):
        data = {"b": [1, 2.5, None], "a": {"name": "naïve ✓"}}
        document = {"report_id": "RP-1", "sha256_of_data": digest(data), "data": data}
        self.assertEqual(self.run_script(document), 0)
        document["data"]["a"]["name"] = "changed"
        self.assertEqual(self.run_script(document), 1)

    def test_bad_input(self):
        self.assertEqual(self.run_script("not json"), 2)
        self.assertEqual(self.run_script({"data": {}}), 2)


if __name__ == "__main__":
    unittest.main()
