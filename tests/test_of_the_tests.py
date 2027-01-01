"""A test that goes through the findings of a check proves nothing when there are none (seventh review).

So each function here is replaced by one that finds nothing or hides everything. Then every test that calls it has to fail.
"""

import importlib
import inspect
import unittest
from unittest import mock

from scripts.command_check import check_command

NOTHING = check_command("true", "linux")
REPLACED = (  # the tests, the function, what stands in its place, and the tests that are about time or about harmless commands
    ("test_command_check", "check_command", lambda *_, **__: NOTHING, {"test_work_of_every_day_passes", "test_a_hostile_command_is_judged_in_time", "test_unfinished_input_is_read"}),
    ("test_redaction", "check_command", lambda *_, **__: NOTHING, set()),
    ("test_redaction", "hide_credentials", lambda text, *_: "*" * len(text), {"test_hostile_text_takes_no_longer", "test_many_names_take_no_longer"}),
    ("test_redaction", "mask_credentials", lambda text: "*" * len(text), {"test_many_names_take_no_longer"}),
)


class TestsThatCanFail(unittest.TestCase):
    def test_no_test_passes_without_a_result(self):
        for name, function, instead, others in REPLACED:
            module, looked_at = importlib.import_module(f"tests.{name}"), set()
            for test in (test for suite in unittest.defaultTestLoader.loadTestsFromModule(module) for test in suite):
                method = test.id().rsplit(".", 1)[-1]
                if f"{function}(" not in inspect.getsource(getattr(type(test), method)) or method in others:
                    continue
                looked_at.add(method)
                result = unittest.TestResult()
                result.failfast = True
                with self.subTest(test=method, function=function), mock.patch.object(module, function, instead):
                    test.run(result)
                    self.assertFalse(result.wasSuccessful())
            self.assertGreater(len(looked_at), 5, name)


if __name__ == "__main__":
    unittest.main()
