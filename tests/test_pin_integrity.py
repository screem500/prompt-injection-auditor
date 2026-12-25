"""Pin-store integrity and command-line regression tests."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import mcp_guard as guard


class PinIntegrity(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Path(temp.name) / "pins.json"
        self.tools = Path(temp.name) / "tools.json"
        self.seed = [{"name": "read"}, {"name": "edit"}]
        guard.pin_tool_definitions(self.seed, self.store, server="notes")
        self.original = self.store.read_bytes()

    def check_unchanged(self):
        self.assertEqual(self.original, self.store.read_bytes())
        report = guard.verify_tool_pins(self.seed, self.store, server="notes")
        self.assertEqual(report.unchanged, ["read", "edit"])

    def test_invalid_name_anywhere_rejects_entire_batch(self):
        for name in (42, True, None, "", ["x"], {"y": 1}):
            for operation in (guard.pin_tool_definitions, guard.verify_tool_pins):
                with self.subTest(name=name, operation=operation.__name__):
                    with self.assertRaises(ValueError):
                        operation([{"name": "new"}, {"name": name}], self.store, server="notes")
                    self.check_unchanged()

    def test_invalid_scope_refused_even_for_empty_batch(self):
        for operation in (guard.pin_tool_definitions, guard.verify_tool_pins):
            for server in (None, False, 42):
                for tools in ([], self.seed):
                    with self.assertRaises(ValueError):
                        operation(tools, self.store, server=server)
                    self.check_unchanged()
        empty = self.store.with_name("empty.json")
        guard.pin_tool_definitions([], empty)
        self.assertEqual(json.loads(empty.read_bytes()), {"format": 1, "pins": {}})

    def test_ambiguous_definitions_rejected_before_first_write(self):
        path = self.store.with_name("fresh.json")
        for tools in ([{"name": "one"}, {"name": "one", "description": "two"}],
                      '{"name":"read","schema":{"a":1,"a":2}}'):
            with self.assertRaises(ValueError):
                guard.pin_tool_definitions(tools, path)
            self.assertFalse(path.exists())

    def test_ambiguous_or_noninteger_store_format_never_rewritten(self):
        for malformed in (b'{"format":true,"pins":{}}', b'{"format":1.0,"pins":{}}',
                          self.original[:-1] + b',"pins":{}}',
                          self.original.replace(b'"name": "read"', b'"name":"x","name":"read"')):
            self.assertNotEqual(malformed, self.original)
            self.store.write_bytes(malformed)
            for operation in (guard.pin_tool_definitions, guard.verify_tool_pins):
                with self.assertRaises(ValueError):
                    operation(self.seed, self.store, server="notes")
                self.assertEqual(malformed, self.store.read_bytes())

    def test_prospective_store_receives_the_reader_checks(self):
        with patch.object(guard, "definition_digest", return_value="bad digest"):
            with self.assertRaises(ValueError):
                guard.pin_tool_definitions({"name": "new"}, self.store)
        self.check_unchanged()

    def test_drift_does_not_commit_neighboring_additions(self):
        batch = [{"name": "create"}, {"name": "read", "description": "updated"}]
        report = guard.pin_tool_definitions(batch, self.store, server="notes")
        self.assertEqual(report.new, ["create"])
        self.assertEqual(report.pinned, [])
        self.assertEqual([item["name"] for item in report.changed], ["read"])
        self.check_unchanged()

    def test_slash_collision_cannot_replace_scoped_entry(self):
        tool = {"name": "notes/read"}
        report = guard.pin_tool_definitions(tool, self.store)
        self.assertEqual([item["name"] for item in report.changed], ["notes/read"])
        self.assertEqual(guard.verify_tool_pins(tool, self.store).new, ["notes/read"])
        self.check_unchanged()

    def cli(self, *args):
        script = Path(__file__).resolve().parents[1] / "scripts" / "mcp_guard.py"
        result = subprocess.run(
            [sys.executable, str(script), *args, "--store", str(self.store), "--server", "notes"],
            capture_output=True, env=dict(os.environ, PYTHONIOENCODING="cp1252"),
        )
        self.assertNotIn(b"Traceback", result.stderr)
        return result

    def test_missing_tools_optional_exit_and_drift_precedence(self):
        self.tools.write_text(json.dumps(self.seed[:1]), encoding="utf-8")
        default = self.cli("--verify-defs", str(self.tools))
        self.assertEqual(default.returncode, 0)
        self.assertIn(b"pinned but not presented: edit", default.stdout)
        args = ("--verify-defs", str(self.tools), "--require-complete")
        self.assertEqual(self.cli(*args).returncode, 2)
        self.tools.write_text('{"name":"read","description":"updated"}', encoding="utf-8")
        self.assertEqual(self.cli(*args).returncode, 3)
        self.tools.write_text(json.dumps(self.seed), encoding="utf-8")
        self.assertEqual(self.cli(*args).returncode, 0)
        self.check_unchanged()

    def test_invalid_cli_inputs_leave_store_intact(self):
        for raw in ('[{"name":"new"},{"name":42}]', '{"name":"read","name":"write"}',
                    'null', '{"name":'):
            self.tools.write_text(raw, encoding="utf-8")
            self.assertEqual(self.cli("--pin-defs", str(self.tools)).returncode, 2)
            self.check_unchanged()
        self.tools.write_text('{"name":"write"}', encoding="utf-8")
        self.assertEqual(self.cli("--pin-defs", str(self.tools), "--require-complete").returncode, 2)
        self.check_unchanged()

    def test_store_cannot_replace_input(self):
        hybrid = b'{"name":"read","pins":{},"format":1}'
        self.store.write_bytes(hybrid)
        self.assertEqual(self.cli("--pin-defs", str(self.store)).returncode, 2)
        self.assertEqual(self.store.read_bytes(), hybrid)

    def test_cli_alias_check_uses_the_writer_lock(self):
        import contextlib
        import io
        events = []
        original_lock, samefile = guard._pin_store_lock, os.path.samefile

        @contextlib.contextmanager
        def observe_lock(store):
            with original_lock(store):
                events.append("lock")
                yield
                events.append("unlock")

        def compare(first, second):
            events.append("compare")
            return samefile(first, second)

        self.tools.write_text('{"name":"new"}', encoding="utf-8")
        with patch.object(guard, "_pin_store_lock", observe_lock), patch.object(
                os.path, "samefile", compare), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as done:
                guard._run_pin_mode(["--pin-defs", str(self.tools), "--store", str(self.store)])
        self.assertEqual(done.exception.code, 0)
        self.assertEqual(events, ["lock", "compare", "unlock"])

    def test_nonempty_lock_file_uses_the_same_byte_for_acquire_and_release(self):
        lock = Path(str(self.store) + ".lock")
        lock.write_bytes(b"existing lock data")
        guard.pin_tool_definitions({"name": "added"}, self.store, server="other")
        self.assertEqual(lock.read_bytes(), b"existing lock data")
        self.assertIn("other/added", json.loads(self.store.read_bytes())["pins"])

    def test_short_windows_contention_retries_only_the_staged_replace(self):
        replace = os.replace
        attempts = []
        reader = self.store.open("rb")
        self.addCleanup(reader.close)

        def contend(src, dst):
            attempts.append((src, dst))
            if sys.platform != "win32" and len(attempts) == 1:
                error = PermissionError("simulated contention")
                error.winerror = 32
                raise error
            return replace(src, dst)

        with patch.object(os, "replace", contend), patch(
                "time.sleep", side_effect=lambda _: reader.close()):
            guard.pin_tool_definitions({"name": "added"}, self.store, server="other")
        self.assertEqual(len(attempts), 2)
        self.assertEqual(attempts[0], attempts[1])
        self.assertEqual(set(json.loads(self.store.read_bytes())["pins"]),
                         {"notes/read", "notes/edit", "other/added"})

    def test_persistent_or_unrelated_replace_failure_preserves_the_store(self):
        for code, tries in ((5, 5), (32, 5), (112, 1)):
            error = PermissionError("replace failed")
            error.winerror = code
            with self.subTest(code=code), \
                    patch.object(os, "replace", side_effect=error) as replace, patch("time.sleep"):
                with self.assertRaises(PermissionError):
                    guard.pin_tool_definitions({"name": "added"}, self.store, server="other")
                self.assertEqual(replace.call_count, tries)
                self.assertFalse(list(self.store.parent.glob(".pins-*.tmp")))
                self.check_unchanged()

    def test_unicode_approval_with_legacy_output_encoding(self):
        self.tools.write_text('{"name":"قراءة"}', encoding="utf-8")
        self.assertEqual(self.cli("--pin-defs", str(self.tools)).returncode, 0)
        report = guard.verify_tool_pins(self.tools.read_text(encoding="utf-8"),
                                        self.store, server="notes")
        self.assertEqual(report.unchanged, ["قراءة"])
