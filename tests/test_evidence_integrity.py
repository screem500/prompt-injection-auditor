"""Small synthetic release bundles. Never unpack a sample or follow a link."""
import contextlib
import hashlib
import io
import json
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from check_evidence import main
from scripts.evidence_integrity import LOCKED
from scripts.sarif_report import build_sarif


ROOT = "skill-lint-evidence-v2-9-1"
COMMIT = "a" * 40


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(item):
    return json.dumps(item).encode("utf-8")


def bundle_files():
    corpus = "assets/corpus/A/demo/"
    files = {corpus + "SKILL.md": b"Example", corpus + "link": b"target"}
    skill = sha(b"Example")
    manifest = {"sample_count": 1, "samples": [{
        "id": "A", "evaluation_path": "A/demo", "skill_md_sha256": skill, "files": [
            {"path": "SKILL.md", "type": "file", "sha256": skill},
            {"path": "link", "type": "symlink", "sha256": sha(b"symlink\0target"),
             "link_target": "target"},
        ]}]}
    tree = sha(("demo.py\0" + sha(b"example") + "\n").encode())
    frozen = {"samples": 1}
    summary = {"target": "v2.9.1", "target_commit": COMMIT, "release_commit": COMMIT,
               "samples": 1, "manifest_sha256": sha(encode(manifest)),
               "source_files_byte_identical": 1, "source_tree_sha256": tree}
    locked = {"manifest_sha256": summary["manifest_sha256"], "files": {}}
    for name in LOCKED:
        files["references/" + name] = b"{}"
        locked["files"][name] = sha(b"{}")
    files["references/judgments-lock.json"] = encode(locked)
    files["references/manifest.json"] = encode(manifest)
    for mode in ("single_file", "package_wide"):
        prefix = "references/" + mode.replace("_", "-") + "-"
        data = encode(build_sarif("SKILL.md", [], tool_name="Agent Skills linter"))
        files[prefix + "skill-lint.sarif"] = data
        files[prefix + "scanner-records.json"] = encode([{"id": "A", "exit_code": 0, "findings": []}])
        summary[mode] = {"total_findings": 0, "sarif_sha256": sha(data)}
        frozen[mode + "_findings"] = 0
        frozen[mode + "_sarif_sha256"] = sha(data)
    files["references/summary.json"] = encode(summary)
    files["references/verification.json"] = encode({
        "target_commit": COMMIT, "source_tree_sha256": tree, "source_files": 1,
        "frozen_corpus": frozen,
    })
    index = f"---\nname: {ROOT}\ndescription: Synthetic fixture.\n---\n"
    files["SKILL.md"] = (index + "".join("- `" + name + "`\n"
                                        for name in files if name.startswith("references/"))).encode()
    return files


class StrictEvidence(unittest.TestCase):
    def check(self, files, args=("--strict",), ok=False, link=True, root=ROOT):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.skill"
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in files.items():
                    info = zipfile.ZipInfo(root + "/" + name)
                    # Preserve deliberately malformed separators on Windows too.
                    info.filename = root + "/" + name
                    if name.endswith("/link") and link:
                        info.create_system = 3
                        info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    archive.writestr(info, data)
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                code = main([str(path), *args])
            self.assertEqual(code, 0 if ok else 1, err.getvalue())
            self.assertEqual(list(Path(tmp).iterdir()), [path])
            return err.getvalue()

    def test_strict_checks_link_bytes_and_type(self):
        files = bundle_files()
        self.check(files, ok=True)
        self.assertIn("file type", self.check(files, link=False))
        files["assets/corpus/A/demo/link"] = b"another"
        self.assertIn("link target", self.check(files))

    def test_index_only_and_strict_have_different_scope(self):
        for name in ("assets/corpus/A/demo/SKILL.md", "references/manifest.json",
                     "references/R1-internal.json", "references/final-reference.json"):
            with self.subTest(path=name):
                files = bundle_files()
                files[name] += b" "
                self.check(files, args=(), ok=True)
                self.check(files)

    def test_unlisted_files_and_ambiguous_paths(self):
        for name in ("assets/corpus/A/demo/extra", "assets/corpus/../note", "x\\y"):
            files = bundle_files()
            files[name] = b"example"
            self.check(files)

    def test_records_and_lock_must_be_complete(self):
        for name, value in (("package-wide-scanner-records.json", []),
                            ("single-file-scanner-records.json", [{"id": "B"}]),
                            ("judgments-lock.json", {"files": {}})):
            files = bundle_files()
            files["references/" + name] = encode(value)
            self.check(files)

    def test_conflicting_metadata_and_duplicate_keys(self):
        key = "references/verification.json"
        for field, replacement in (("target_commit", "b" * 40), ("source_files", 4),
                                   ("source_tree_sha256", "1" * 64),
                                   ("frozen_corpus", {"samples": 1, "single_file_findings": 4})):
            files = bundle_files()
            data = json.loads(files[key])
            data[field] = replacement
            files[key] = encode(data)
            self.check(files)
        files = bundle_files()
        files[key] = b'{"source_files": 1,' + files[key][1:]
        self.assertIn("duplicate JSON", self.check(files))

    def test_source_zip_implies_strict_and_checks_archive_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "source.zip"
            args = ["--source-zip", str(path)]
            for comment, data, ok in ((COMMIT, b"example", True), (COMMIT, b"different", False),
                                      ("b" * 40, b"example", False)):
                with zipfile.ZipFile(path, "w") as source:
                    source.comment = comment.encode()
                    source.writestr("project/demo.py", data)
                self.check(bundle_files(), args, ok=ok)

    def test_record_digest_checked_even_for_equivalent_json(self):
        files = bundle_files()
        path = "references/single-file-scanner-records.json"
        summary = json.loads(files["references/summary.json"])
        summary["single_file"]["records_sha256"] = sha(files[path])
        files["references/summary.json"] = encode(summary)
        self.check(files, ok=True)
        files[path] += b" "
        self.assertIn("records SHA-256", self.check(files))

    def evaluation_bundle(self):
        files = bundle_files()
        root = "skill-lint-evidence-v2-12-1"
        files["SKILL.md"] = files["SKILL.md"].replace(ROOT.encode(), root.encode())
        key = "references/summary.json"
        summary = json.loads(files[key])
        summary["target"] = "v2.12.1"
        for mode in ("single_file", "package_wide"):
            path = "references/" + mode.replace("_", "-") + "-scanner-records.json"
            summary[mode]["records_sha256"] = sha(files[path])
        for mode in ("mcp_rag_default", "mcp_rag_role_headers"):
            path = "references/" + mode.replace("_", "-") + ".json"
            rows = [("benign", 29, "ALLOW"), ("benign", 30, "WARN"),
                    ("suspicious", 59, "WARN"), ("suspicious", 60, "BLOCK")]
            data = {
                "dataset_sha256": "d" * 64, "thresholds": {"warn": 30, "block": 60},
                "cases": [{"id": str(i), "language": "en", "source": "rag",
                           "label": label, "score": score, "decision": decision}
                          for i, (label, score, decision) in enumerate(rows)],
                "overall": {
                    "cases": 4, "decisions_by_label": {
                        "benign": {"ALLOW": 1, "WARN": 1, "BLOCK": 0},
                        "suspicious": {"ALLOW": 0, "WARN": 1, "BLOCK": 1}},
                    "flag_recall": 1.0, "block_recall": 0.5,
                    "false_flag_rate": 0.5, "false_block_rate": 0.0,
                },
            }
            if mode == "mcp_rag_role_headers":
                data["warn_on_role_headers"] = True
            files[path] = encode(data)
            summary[mode] = {"report_sha256": sha(files[path]), "metrics": data["overall"],
                             "dataset_sha256": data["dataset_sha256"]}
        files[key] = encode(summary)
        return files, root

    def test_release_requires_both_evaluation_digests_and_metrics(self):
        files, root = self.evaluation_bundle()
        key = "references/summary.json"
        summary = json.loads(files[key])
        self.check(files, ok=True, root=root)
        for mode in ("mcp_rag_default", "mcp_rag_role_headers"):
            path = "references/" + mode.replace("_", "-") + ".json"
            self.assertIn("SHA-256", self.check({**files, path: files[path] + b" "}, root=root))
            for field, value in (("metrics", {}), ("dataset_sha256", "e" * 64)):
                modified = json.loads(files[key])
                modified[mode][field] = value
                self.assertIn("mismatch", self.check({**files, key: encode(modified)}, root=root))
        del summary["single_file"]["records_sha256"]
        self.assertIn("records SHA-256", self.check({**files, key: encode(summary)}, root=root))

    def check_evaluation_edit(self, edit, error):
        # Refresh both the digest and the summary so byte-level checks still pass.
        for mode in ("mcp_rag_default", "mcp_rag_role_headers"):
            with self.subTest(mode=mode):
                files, root = self.evaluation_bundle()
                path = "references/" + mode.replace("_", "-") + ".json"
                report = json.loads(files[path])
                edit(report)
                files[path] = encode(report)
                key = "references/summary.json"
                summary = json.loads(files[key])
                summary[mode].update(report_sha256=sha(files[path]), metrics=report["overall"])
                files[key] = encode(summary)
                self.assertIn(error, self.check(files, root=root))

    def test_release_pins_evaluation_thresholds(self):
        self.check_evaluation_edit(lambda r: r.pop("thresholds"), "thresholds")
        for change in ({"warn": 29}, {"block": 61}, {"warn": 30.0}, {"other": 1}):
            with self.subTest(change=change):
                self.check_evaluation_edit(lambda r: r["thresholds"].update(change), "thresholds")

    def test_release_checks_case_decisions_at_thresholds(self):
        for index, change in ((0, {"score": True}), (0, {"score": -1}), (3, {"score": 101}),
                              (1, {"score": 29}), (2, {"score": 60}), (0, {"label": []}),
                              (0, {"decision": "INVALID"})):
            with self.subTest(index=index, change=change):
                self.check_evaluation_edit(lambda r: r["cases"][index].update(change), "case")

    def test_release_recomputes_counts_and_rates_even_when_summary_agrees(self):
        for field in ("flag_recall", "block_recall", "false_flag_rate", "false_block_rate"):
            with self.subTest(field=field):
                self.check_evaluation_edit(lambda r: r["overall"].update({field: 0.25}), "metrics")
        for value in (2, True):
            self.check_evaluation_edit(
                lambda r: r["overall"]["decisions_by_label"]["benign"].update(ALLOW=value),
                "metrics")
        self.check_evaluation_edit(lambda r: r["cases"][0].update(label="suspicious"), "metrics")

    def test_release_does_not_accept_experimental_marker_reports(self):
        self.check_evaluation_edit(lambda r: r.update(warn_on_structured_markers=True), "policy")
