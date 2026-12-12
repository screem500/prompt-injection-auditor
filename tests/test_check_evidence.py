import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from check_evidence import main


def evidence_files(legacy=False):
    target = "v2.8.10" if legacy else "v2.9.0"
    folder = "skill-lint-evidence-" + target.replace(".", "-")
    summary = {"target": target}
    files = {}
    prefixes = [""] if legacy else ["single-file-", "package-wide-"]
    for prefix in prefixes:
        report = json.dumps({"version": "2.1.0", "runs": [], "properties": {"mode": prefix}}).encode()
        files[f"references/{prefix}skill-lint.sarif"] = report
        files[f"references/{prefix}scanner-records.json"] = b"[]"
        digest = hashlib.sha256(report).hexdigest()
        if legacy:
            summary["sarif_sha256"] = digest
        else:
            summary[prefix[:-1].replace("-", "_")] = {"sarif_sha256": digest}
    files["references/summary.json"] = json.dumps(summary).encode()
    index = f"---\nname: {folder}\ndescription: Example reports.\n---\n"
    index += "".join(f"- `{path}`\n" for path in files)
    files["SKILL.md"] = index.encode()
    return folder, files


class EvidenceChecks(unittest.TestCase):
    def check(self, folder, files, expected=1):
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "evidence.skill"
            with zipfile.ZipFile(bundle, "w") as archive:
                for path, data in files.items():
                    archive.writestr(folder + "/" + path, data)
            errors = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
                result = main([str(bundle)])
            self.assertEqual(result, expected, errors.getvalue())
            self.assertEqual(list(Path(directory).iterdir()), [bundle])
            return errors.getvalue()

    def test_both_report_layouts(self):
        for legacy in (True, False):
            self.check(*evidence_files(legacy), expected=0)

    def test_folder_and_name_match_summary_target(self):
        folder, files = evidence_files()
        self.assertIn("folder", self.check("other", files))
        files["SKILL.md"] = files["SKILL.md"].replace(b"v2-9-0", b"v2-8-9")
        self.assertIn("name", self.check(folder, files))

    def test_index_needs_a_description(self):
        folder, files = evidence_files()
        files["SKILL.md"] = files["SKILL.md"].replace(b"description: Example reports.\n", b"")
        self.assertIn("frontmatter", self.check(folder, files))

    def test_index_must_list_both_modes_and_references_must_resolve(self):
        folder, files = evidence_files()
        files["SKILL.md"] = files["SKILL.md"].replace(b"package-wide-", b"")
        errors = self.check(folder, files)
        self.assertIn("missing references/scanner-records.json", errors)
        self.assertIn("missing references/skill-lint.sarif", errors)
        self.assertIn("index references/package-wide-scanner-records.json", errors)
        self.assertIn("index references/package-wide-skill-lint.sarif", errors)

    def test_missing_record_or_changed_sarif_fails(self):
        folder, files = evidence_files()
        del files["references/single-file-scanner-records.json"]
        files["references/package-wide-skill-lint.sarif"] += b"\n"
        errors = self.check(folder, files)
        self.assertIn("missing references/single-file-scanner-records.json", errors)
        self.assertIn("package-wide-skill-lint.sarif SHA-256", errors)

    def test_invalid_summary_is_rejected(self):
        folder, files = evidence_files()
        for summary in (b"{", b"[]", b"{}", b'{"target":"v2.9.0"}'):
            files["references/summary.json"] = summary
            self.check(folder, files)
