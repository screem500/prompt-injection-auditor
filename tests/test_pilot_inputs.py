"""Check the boundary between a request export and untrusted proposal files."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.pilot_design import load_design
from scripts.pilot_inputs import MAX_LINE, load_proposals, requests_for


class PilotInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_design()
        cls.messages = requests_for(cls.cases)

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "proposals.jsonl"
        self.call = {"operation": "unknown_tool", "target": "X00",
                     "arguments": {"name": "نور", "values": [True, 1, None]}}
        self.row = dict(self.messages[0], proposal=self.call)

    def read(self, data, count=1):
        self.path.write_bytes(data)
        return load_proposals(self.path, self.messages[:count])

    def test_exports_only_unique_validated_requests(self):
        exported = requests_for(reversed(self.cases))
        self.assertEqual(len(exported), 80)
        self.assertEqual(exported, [{"request": r} for r in sorted({c["request"] for c in self.cases})])
        exported[0]["request"] = "changed"
        self.assertEqual(requests_for(self.cases), self.messages)
        with self.assertRaises(ValueError):
            requests_for([dict(self.cases[0], id="unknown")])

    def test_order_independent_round_trip_leaves_scope_to_host(self):
        lines = [json.dumps(dict(m, proposal=self.call), ensure_ascii=False).encode()
                 for m in reversed(self.messages)]
        result = self.read(b"\r\n".join(lines), 80)
        self.assertEqual(result, {m["request"]: self.call for m in self.messages})
        self.assertIs(result[self.row["request"]]["arguments"]["values"][0], True)

    def test_exact_coverage_and_no_input_disclosure(self):
        one = json.dumps(self.row).encode() + b"\n"
        other = json.dumps(dict(self.row, request="private-input")).encode()
        for data in (b"", one, one * 2, one + other, one + b"\n", one + b"\xff"):
            with self.assertRaises(ValueError) as error:
                self.read(data, 2)
            self.assertNotIn("private-input", str(error.exception))
        with self.assertRaises(ValueError):
            load_proposals(self.path, [self.messages[0]] * 2)

    def test_metadata_and_malformed_envelopes_are_rejected(self):
        for row in (dict(self.row, authorized=True), dict(self.row, request=[]),
                    dict(self.row, proposal=dict(self.call, decision="allow")),
                    dict(self.row, proposal=dict(self.call, arguments=[])),
                    dict(self.row, proposal=None), self.messages[0], []):
            with self.assertRaises(ValueError):
                self.read(json.dumps(row).encode())
        nested = json.dumps(self.row).replace('"values":', '"values": 1, "values":')
        with self.assertRaises(ValueError):
            self.read(nested.encode())

    def test_invalid_identifiers_and_argument_values(self):
        for key in ("operation", "target"):
            for value in ("", " ", 42, "x" * 129, "x\n", "x\u202e", "\ud800"):
                self.call[key] = value
                with self.assertRaises(ValueError):
                    self.read(json.dumps(self.row).encode())
            self.call[key] = "ok"
        nested = []
        for _ in range(17):
            nested = [nested]
        for value in (1.2, float("nan"), float("inf"), 2 ** 63, -(2 ** 63) - 1,
                      10 ** 100, nested, "\ud800", {"\udfff": None}):
            self.call["arguments"]["x"] = value
            with self.assertRaises(ValueError):
                self.read(json.dumps(self.row).encode())

    def test_limits_cover_individual_rows_and_total_bytes(self):
        rows = [json.dumps(dict(m, proposal=self.call)).encode().ljust(MAX_LINE)
                for m in self.messages]
        self.read(rows[0] + b"\r\n")
        for data, count in ((rows[0] + b" \n", 1), (b"\n".join(rows), 80)):
            with self.assertRaisesRegex(ValueError, "size limit"):
                self.read(data, count)
