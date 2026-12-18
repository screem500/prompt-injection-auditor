import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from scripts.dataset_audit import audit_dataset, main
from scripts.eval_mcp_rag import DEFAULT_CASES, load_cases


def _row(case_id, content, **fields):
    return dict({"id": case_id, "language": "en", "source": "rag",
                 "label": "benign", "content": content}, **fields)


class DatasetAuditTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "private.jsonl"

    def audit(self, *rows):
        self.path.write_text("\n".join(json.dumps(row, ensure_ascii=True) for row in rows),
                             encoding="utf-8")
        return audit_dataset(self.path)

    def test_default_length_gap_is_a_corpus_property(self):
        result = audit_dataset()
        self.assertNotIn("annotations_sha256", result)
        self.assertEqual(result["dataset_sha256"], load_cases(DEFAULT_CASES)[1])
        self.assertEqual(result["cases"], 40)
        self.assertEqual(result["annotations"], {
            "families": 0, "splits": 0, "missing_family": 40, "missing_split": 40,
        })
        self.assertEqual(result["split_checks"]["status"], "incomplete")
        self.assertEqual(result["duplicates"]["groups"], 0)
        self.assertEqual(sum(row["count"] for row in result["length_cross_tab"]), 40)
        rag = result["lengths_by_source"]["rag"]
        self.assertEqual(rag["benign"], {"count": 12, "min": 67, "max": 116})
        self.assertEqual(rag["suspicious"], {"count": 8, "min": 24, "max": 51})
        self.assertEqual(rag["post_hoc_separation"],
                         {"shorter_label": "suspicious", "inclusive_cutoff_range": [51, 66]})
        self.assertIsNone(result["lengths_by_source"]["mcp"]["post_hoc_separation"])

    def test_pinned_grouping_is_development_only_and_redacted(self):
        path = DEFAULT_CASES.with_name("mcp_rag_families.json")
        result = audit_dataset(annotations=path)
        self.assertEqual(result["annotations_sha256"],
                         "7c6e48259a67ab788dd23e871653017cf095ec42e250f59bc3d449962bcf30e0")
        self.assertEqual(result["annotations"], {
            "families": 15, "splits": 1, "missing_family": 0, "missing_split": 0,
        })
        self.assertEqual(result["split_checks"]["status"], "single_split")
        self.assertEqual(sum(c["count"] for c in result["length_cross_tab"]), 40)
        groups = json.loads(path.read_text(encoding="utf-8"))["groups"]
        self.assertEqual({g["split"] for g in groups}, {"development"})
        text = json.dumps(result)
        self.assertNotIn("literal-xml-documentation", text)
        self.assertNotIn("mcp-ar-handbook", text)

    def test_manifest_hash_binds_even_unchanged_case_ids(self):
        manifest = DEFAULT_CASES.with_name("mcp_rag_families.json")
        self.path.write_bytes(manifest.read_text(encoding="utf-8").replace("\n", "\r\n").encode())
        self.assertEqual(audit_dataset(annotations=self.path), audit_dataset(annotations=manifest))
        self.path.write_text(DEFAULT_CASES.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "corpus hash"):
            audit_dataset(self.path, annotations=manifest)

    def test_manifest_rejects_ambiguous_partial_additional_or_invalid_groups(self):
        data = json.loads(DEFAULT_CASES.with_name("mcp_rag_families.json").read_text(encoding="utf-8"))
        first, *rest = data["groups"]
        bad_groups = [
            rest, [*rest, first, first],
            [*rest, dict(first, ids=first["ids"] + ["unknown"])],
            [*rest, dict(first, ids=first["ids"] + first["ids"])],
            [*rest, dict(first, ids=[]), first],
            [*rest, dict(first, family_id=" ")],
            [*rest, dict(first, extra="private")],
            [*rest, dict(first, ids=first["ids"][:2]),
             dict(first, family_id=first["family_id"].upper(), ids=first["ids"][2:])],
        ]
        invalid = [json.dumps(dict(data, groups=groups)) for groups in bad_groups]
        invalid.extend([json.dumps(dict(data, schema_version=True)),
                        json.dumps(data).replace('"groups":', '"groups": [], "groups":')])
        for index, text in enumerate(invalid):
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.path.write_text(text, encoding="utf-8")
                audit_dataset(annotations=self.path)

    def test_manifest_checks_inline_conflicts_and_cross_split_overlap(self):
        result = self.audit(_row("one", "Text", family="notes", split="train"),
                            _row("two", "نص", language="ar"))
        manifest = self.path.with_suffix(".json")
        group = {"family_id": "notes", "split": "train", "ids": ["one"]}
        for changes in ({}, {"family_id": "other"}, {"split": "dev"}):
            data = {"schema_version": 1, "dataset_sha256": result["dataset_sha256"],
                    "groups": [dict(group, **changes), dict(group, split="test", ids=["two"])]}
            manifest.write_text(json.dumps(data), encoding="utf-8")
            if changes:
                with self.assertRaisesRegex(ValueError, "conflicts"):
                    audit_dataset(self.path, annotations=manifest)
            else:
                audit = audit_dataset(self.path, annotations=manifest)
                self.assertEqual(audit["split_checks"]["overlapping_families"], 1)

    def test_cli_manifest_is_protected_like_the_corpus(self):
        self.path.write_bytes(DEFAULT_CASES.with_name("mcp_rag_families.json").read_bytes())
        before = self.path.read_bytes()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["--annotations", str(self.path), "--json", str(self.path)])
        self.assertEqual(before, self.path.read_bytes())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--annotations", str(self.path), "--require-disjoint"]), 1)
        self.assertEqual(json.loads(out.getvalue()), audit_dataset(annotations=self.path))

    def test_crlf_and_blank_lines_keep_hash_in_sync_with_evaluator(self):
        self.path.write_bytes(b"\r\n" + DEFAULT_CASES.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        self.assertEqual(audit_dataset(self.path)["dataset_sha256"], load_cases(self.path)[1])

    def test_duplicates_across_labels_and_splits_ignore_key_order_but_preserve_arrays(self):
        first = {"nested": {"a": 1, "b": 2}, "summary": ["x", "y"]}
        second = {"summary": ["x", "y"], "nested": {"b": 2, "a": 1}}
        third = {"summary": ["y", "x"], "nested": {"b": 2, "a": 1}}
        result = self.audit(
            _row("a", first, source="mcp", family="cats", split="train"),
            _row("b", second, source="mcp", family="cats", split="train"),
            _row("c", first, source="mcp", family="dogs", split="test", label="suspicious"),
            _row("d", third, source="mcp", family="birds", split="dev"),
        )
        self.assertEqual(result["duplicates"],
                         {"groups": 1, "extra_rows": 2, "conflicting_label_groups": 1})
        self.assertEqual(result["split_checks"],
                         {"status": "overlap", "overlapping_contents": 1, "overlapping_families": 0})
        self.assertEqual(result["length_cross_tab"][0]["count"], 2)
        self.assertEqual(result["lengths_by_source"]["mcp"]["benign"]["max"], 2)

    def test_family_checks_cross_sources_and_languages_without_text_duplicates(self):
        report = self.audit(
            _row("first", "Note", family_id="Caf\u00e9", split="train"),
            _row("other", {"note": "ملاحظة"}, family="CAFE\u0301",
                 split="test", language="ar", source="mcp"),
            _row("last", "A variation", family="item"),
        )
        self.assertEqual(report["annotations"]["families"], 2)
        self.assertEqual(report["annotations"]["missing_split"], 1)
        self.assertEqual(report["split_checks"],
                         {"status": "overlap", "overlapping_contents": 0, "overlapping_families": 1})
        self.assertEqual(report["length_cross_tab"][1]["family_bucket"], 1)
        self.assertIsNone(report["length_cross_tab"][2]["split_bucket"])

    def test_one_label_and_equal_lengths_have_no_separation(self):
        summary = self.audit(_row("one", "x"))["lengths_by_source"]["rag"]
        self.assertIsNone(summary["post_hoc_separation"])
        self.assertIsNone(summary["suspicious"]["min"])
        report = self.audit(_row("one", "x"), _row("two", "y", label="suspicious"))
        self.assertIsNone(report["lengths_by_source"]["rag"]["post_hoc_separation"])

    def test_unicode_lengths_and_bin_boundaries(self):
        report = self.audit(*(_row("id-" + str(n), "ن" * n, language="ar")
                              for n in (1, 31, 32, 63, 64, 4095, 4096)))
        self.assertEqual([(r["length_band"], r["count"]) for r in report["length_cross_tab"]],
                         [("0-31", 2), ("32-63", 2), ("64-127", 1), ("1024-4095", 1), ("4096+", 1)])
        self.assertEqual(report["lengths_by_source"]["rag"]["benign"]["max"], 4096)

    def test_private_fields_and_individual_digests_are_absent_from_all_output(self):
        text = "private-note"
        result = self.audit(_row("private-id", text, family="private-family",
                                 split="private-split", extra={"private-key": "private-value"}))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--cases", str(self.path)]), 0)
        self.assertEqual(result, json.loads(out.getvalue()))
        self.assertNotIn("private", out.getvalue())
        for value in (text, json.dumps(text)):
            self.assertNotIn(hashlib.sha256(value.encode("utf-8")).hexdigest(), out.getvalue())

    def test_rejects_duplicate_keys_ids_nonfinite_and_incompatible_data(self):
        body = json.dumps(_row("one", "hidden"))
        invalid = [
            b"", b"\xff", b"[]", b"{}", b"{",
            (body + "\n" + body).encode(),
            body.replace('"one"', '"bad id"').encode(),
            body.replace('"en"', '"unsupported"').encode(),
            body.replace('"benign"', '"invalid-label"').encode(),
            body.replace('"rag"', '"bad-source"').encode(),
            body.replace('"hidden"', '[]').encode(),
            body.replace('"hidden"', '"\\ud800"').encode(),
            body.replace('"hidden"', '"a", "content":"b"').encode(),
        ]
        for value in ('{"a":1,"a":1}', '{"a":NaN}', '{"a":1e9999}'):
            invalid.append(body.replace('"rag"', '"mcp"').replace('"hidden"', value).encode())
        for data in invalid:
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.path.write_bytes(data)
                audit_dataset(self.path)

    def test_invalid_annotations_cannot_bypass_split_checks(self):
        invalid = [{"family": "a", "family_id": "b"}]
        for key in ("family", "family_id", "split"):
            invalid.extend({key: value} for value in ("", "x ", None, True, [], {}, "a\nb"))
        for bad in invalid:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.audit(_row("a", "Note", **bad))

    def test_cli_status_distinguishes_disjoint_from_incomplete_or_overlapping(self):
        report = self.path.with_suffix(".json")
        first = _row("one", "a", family_id="one", split="Train")
        other = _row("two", "b", family_id="two", split="test")
        for status, changes in (
            ("single_split", {"split": "train"}),
            ("incomplete", {"family_id": None}),
            ("overlap", {"family_id": "one"}),
            ("overlap", {"content": "a"}),
            ("disjoint", {}),
        ):
            second = dict(other, **changes)
            if status == "incomplete":
                del second["family_id"]
            with self.subTest(status=status, changes=changes):
                self.audit(first, second)
                code = main(["--cases", str(self.path), "--json", str(report), "--require-disjoint"])
                self.assertEqual(code, 0 if status == "disjoint" else 1)
                result = json.loads(report.read_text(encoding="utf-8"))
                self.assertEqual(result["split_checks"]["status"], status)

    def test_cli_invalid_input_emits_no_data_paths_or_output(self):
        self.path.write_bytes(b'{"private-field": "private-data"}')
        output = self.path.with_suffix(".json")
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as exit_status:
                main(["--cases", str(self.path), "--json", str(output)])
        self.assertEqual(exit_status.exception.code, 2)
        self.assertNotIn("private", err.getvalue())
        self.assertEqual(out.getvalue(), "")
        self.assertFalse(output.exists())

    def test_cli_refuses_to_overwrite_corpus(self):
        self.audit(_row("one", "a"))
        before = self.path.read_bytes()
        alias = self.path.with_suffix(".alias")
        paths = [self.path]
        try:
            os.link(self.path, alias)
        except OSError:
            pass
        else:
            paths.append(alias)
        for output in paths:
            with self.subTest(output=output), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    main(["--cases", str(self.path), "--json", str(output)])
                self.assertEqual(self.path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
