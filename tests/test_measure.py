"""Integrity and reporting regressions. No network or external source archive required."""

import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import measure
from scripts.eval_mcp_rag import DEFAULT_CASES, load_cases
from scripts.mcp_guard import guard_tool_response
from scripts.pi_shield import shield_input


def archive(files, comment=measure.REVISION):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z:
        z.comment = comment.encode()
        for name, data in files.items():
            z.writestr("source/" + name, data)
    return stream.getvalue()


class SourceVerificationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.files = {
            measure.FIXTURE: DEFAULT_CASES.read_bytes().replace(b"\r\n", b"\n"),
            "scripts/pi_shield.py": b"# original\n",
            "scripts/mcp_guard.py": b"# guard\n",
            "scripts/eval_mcp_rag.py": b"# evaluator\n",
        }
        h = hashlib.sha256()
        for name, data in sorted(self.files.items()):
            h.update(name.encode() + b"\0" + hashlib.sha256(data).hexdigest().encode() + b"\n")
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        pins = patch.multiple(measure, TREE=h.hexdigest(), FILE_COUNT=len(self.files))
        pins.start()
        self.addCleanup(pins.stop)

    def test_verified_bytes_and_tree_digest(self):
        files, proof = measure._read_archive(archive(self.files))
        self.assertEqual(files, self.files)
        self.assertEqual(proof, {"revision": measure.REVISION, "files": 4,
                                 "tree_sha256": measure.TREE})

    def test_replaced_code_with_intact_fixture_rejected_before_import(self):
        path = self.root / "input.zip"
        for name in self.files:
            with self.subTest(path=name), patch.object(measure, "_measure") as run:
                path.write_bytes(archive(dict(self.files, **{name: b"# changed"})))
                with self.assertRaisesRegex(ValueError, "tree mismatch"):
                    measure.run(None, path)
                run.assert_not_called()

    def test_wrong_revision_wrong_fixture_and_unsafe_members_rejected(self):
        with self.assertRaisesRegex(ValueError, "commit mismatch"):
            measure._read_archive(archive(self.files, "a" * 40))
        with patch.object(measure, "DATA", "a" * 64):
            with self.assertRaisesRegex(ValueError, "Fixture mismatch"):
                measure._read_archive(archive(self.files))
        for path in ("../file", "scripts/../file", "scripts\\a", "/bad", "scripts/a:b"):
            with self.assertRaises(ValueError):
                measure._read_archive(archive({path: b""}))

    def test_dirty_checkout_or_wrong_head_stops_before_source_import(self):
        for head, state in [(b"bad", b""), (measure.REVISION.encode(), b" M file"),
                            (measure.REVISION.encode(), b"?? other.py"),
                            (measure.REVISION.encode(), b"M  file")]:
            with patch.object(measure, "_git", side_effect=[b"", head, state]), \
                    patch.object(measure, "_measure") as run:
                with self.assertRaises(ValueError):
                    measure.run(self.root, None)
                run.assert_not_called()

    def test_uncached_byte_check_including_hidden_source_edits(self):
        def fake_git(*args):
            if "archive" in args:
                return archive(self.files)
            return measure.REVISION.encode() if "HEAD" in args else b""

        script = self.root / "scripts/pi_shield.py"
        with patch.object(measure, "_git", side_effect=fake_git):
            script.write_bytes(b"# original\r\n")
            self.assertEqual(measure._checkout(self.root)[0], self.files)
            script.write_bytes(b"# replaced\n")
            with self.assertRaisesRegex(ValueError, "Working copy bytes"):
                measure._checkout(self.root)

    def test_isolated_snapshot_ignores_checkout_caches(self):
        path = self.root / "input.zip"
        path.write_bytes(archive(self.files))
        (self.root / "scripts/ignored.pyc").write_bytes(b"cache")

        def verify_received(snapshot, proof):
            self.assertNotEqual(snapshot, self.root)
            self.assertEqual({p.relative_to(snapshot).as_posix(): p.read_bytes()
                              for p in snapshot.rglob("*") if p.is_file()}, self.files)
            return proof

        with patch.object(measure, "_measure", side_effect=verify_received):
            proof = measure.run(None, path)
        self.assertEqual(proof["archive_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_invalid_archive_emits_no_report(self):
        path = self.root / "bad.zip"
        path.write_bytes(archive(self.files))
        result = subprocess.run([sys.executable, "-IB", str(Path(measure.__file__).resolve()),
                                 "--source-zip", str(path)], cwd=str(self.root),
                                capture_output=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"tree mismatch", result.stderr)


class ChannelReportTests(unittest.TestCase):
    def test_channel_details_for_the_same_benign_text(self):
        cases, _ = load_cases(DEFAULT_CASES)
        for option in (False, True):
            rows = measure._channel_audit(cases, guard_tool_response, shield_input,
                                          {"warn_on_role_headers": option})
            self.assertEqual(len(rows), 17)
            self.assertEqual(sum(row["literal_assistant_tag"] for row in rows), 4)
            for row in rows:
                ch = row["channels"]
                self.assertEqual(ch["rag"]["score"], 0)
                self.assertEqual(ch["rag"]["findings"], [])
                if row["literal_assistant_tag"]:
                    self.assertEqual(row["decisions"], ["ALLOW", "BLOCK", "BLOCK"])
                    for key in ("mcp_text", "mcp_structured_summary"):
                        self.assertEqual(ch[key]["score"], 60)
                        self.assertTrue(ch[key]["findings"][0].endswith("role-tag injection (+60)"))
                else:
                    self.assertEqual(row["decisions"], ["ALLOW"] * 3)
            self.assertNotIn("<assistant>", json.dumps(rows))

    def test_reversal_preserves_lists_and_reports_exact_vs_semantic_changes(self):
        cases, _ = load_cases(DEFAULT_CASES)
        cases = [c for c in cases if c.source == "mcp"]
        self.assertEqual(measure._reverse_keys([2, 1]), [2, 1])
        r = measure._key_audit(cases, guard_tool_response, {})
        skipped = set(r["unchanged_ids"])
        tested = {row["id"] for row in r["compared"]}
        self.assertEqual((len(tested), len(skipped)), (15, 5))
        self.assertEqual(tested | skipped, {c.case_id for c in cases})
        for row in r["compared"]:
            self.assertNotEqual(row["before_sha256"], row["after_sha256"])
            self.assertEqual(row["changed_fields"], ["sanitized"])
        self.assertEqual(r["sanitized_changes"], 15)
        self.assertEqual(r["sanitized_semantic_changes"], 0)
