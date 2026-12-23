import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts.dataset_audit import main


class DatasetPrecisionTests(unittest.TestCase):
    def compare(self, first, second, duplicate):
        # Use literal JSON tokens so these test inputs never pass through float.
        rows = [
            '{"id":"%s","source":"mcp","label":"benign","language":"en",'
            '"family":"%s","split":"%s","content":{"nested":[{"value":%s}]}}'
            % (name, name, name, value)
            for name, value in (("a", first), ("b", second))
        ]
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()) as out:
            path = Path(temp) / "cases.jsonl"
            path.write_text("\n".join(rows), encoding="utf-8")
            status = main(["--cases", str(path), "--require-disjoint"])
        data = json.loads(out.getvalue())
        self.assertEqual(status, int(duplicate))
        self.assertEqual(data["duplicates"]["groups"], int(duplicate))
        self.assertEqual(data["split_checks"]["overlapping_contents"], int(duplicate))

    def test_distinct_decimals_do_not_collapse_to_one_float(self):
        for first, second in (("1.0", "1.0000000000000001"), ("0.0", "1e-500"),
                              ("1.0", "1." + "0" * 35 + "1")):
            with self.subTest(second=second):
                self.compare(first, second, False)

    def test_equivalent_decimal_spellings_still_overlap(self):
        for first, second in (("1.0", "100e-2"), ("0.0", "0e-500"), ("1.2300", "1.23")):
            with self.subTest(second=second):
                self.compare(first, second, True)

    def test_decimal_cannot_alias_a_user_string_or_array(self):
        for value in ('"1.0"', '["decimal",0,"1",0]'):
            with self.subTest(value=value):
                self.compare("1.0", value, False)
