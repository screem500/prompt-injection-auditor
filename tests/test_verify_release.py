"""Exercise the public CLI with small real archives and no network."""

import contextlib
import io
from pathlib import Path
import stat
import tempfile
import unittest
import zipfile

from tests.test_evidence_integrity import COMMIT, ROOT, bundle_files, encode, sha
from verify_release import main


class VerifyRelease(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.metadata = self.folder / "release.json"
        self.source = self.folder / "source.zip"
        self.sums = self.folder / "SHA256SUMS.txt"
        self.release = dict(draft=False, prerelease=False,
                            published_at="2026-12-18T11:25:01Z", immutable=True)
        self.write_source()
        self.write_bundle("v2.11.0")

    def write_bundle(self, tag):
        self.release["tag_name"] = tag
        self.bundle = self.folder / f"skill-lint-evidence-{tag}.skill"
        root = "skill-lint-evidence-" + tag.replace(".", "-")
        files = bundle_files()
        files["SKILL.md"] = files["SKILL.md"].replace(ROOT.encode(), root.encode())
        files["references/summary.json"] = files["references/summary.json"].replace(
            b"v2.9.1", tag.encode())
        with zipfile.ZipFile(self.bundle, "w") as archive:
            for name, data in files.items():
                info = zipfile.ZipInfo(root + "/" + name)
                if name.endswith("/link"):
                    info.create_system = 3
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(info, data)
        self.entry = f"{sha(self.bundle.read_bytes())}  {self.bundle.name}\n".encode()
        self.sums.write_bytes(self.entry)
        self.refresh_assets()

    def write_source(self, data=b"example"):
        with zipfile.ZipFile(self.source, "w") as source:
            source.comment = COMMIT.encode()
            source.writestr("project/demo.py", data)

    def refresh_assets(self):
        self.release["assets"] = [
            dict(name=path.name, size=path.stat().st_size, state="uploaded",
                 digest="sha256:" + sha(path.read_bytes()))
            for path in (self.bundle, self.sums)
        ]

    def check(self, expected, *, tag="v2.11.0", commit=COMMIT, legacy=False,
              draft=False, raw=None, ok=False):
        self.metadata.write_bytes(encode(self.release) if raw is None else raw)
        args = ["--tag", tag, "--commit", commit, "--source-zip", str(self.source),
                "--release-json", str(self.metadata), "--assets-dir", str(self.folder)]
        if legacy:
            args.append("--allow-legacy")
        if draft:
            args.append("--draft")
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = main(args)
        self.assertEqual(code, 0 if ok else 1, output.getvalue())
        self.assertIn(expected, output.getvalue())

    def test_immutable_release(self):
        self.write_bundle("v2.11.1")
        self.check("OK (immutable)", tag="v2.11.1", ok=True)

    def test_draft_preflight_cannot_accept_a_published_release(self):
        self.check("unpublished stable draft", draft=True)
        self.release.update(draft=True, immutable=False)
        self.check("unpublished stable draft", draft=True)
        self.release["published_at"] = None
        self.check("published stable")
        self.check("OK (draft only)", draft=True, ok=True)
        self.check("expected commit", draft=True, commit="b" * 40)
        self.release["prerelease"] = True
        self.check("unpublished stable draft", draft=True)
        with self.assertRaises(SystemExit) as error:
            self.check("", draft=True, legacy=True)
        self.assertEqual(error.exception.code, 2)

    def test_legacy_permission_is_bounded(self):
        self.release["immutable"] = False
        self.check("not confirmed immutable")
        self.check("OK (legacy mutable)", legacy=True, ok=True)
        self.write_bundle("v2.11.1")
        self.check("not confirmed immutable", tag="v2.11.1", legacy=True)

    def test_reject_missing_or_ambiguous_immutability(self):
        del self.release["immutable"]
        self.check("not confirmed immutable", legacy=True)
        self.release["immutable"] = 1
        self.check("not confirmed immutable")
        self.check("duplicate JSON", raw=b'{"immutable":true,' + encode(self.release)[1:])

    def test_published_stable_release_required(self):
        for key, value in (("draft", True), ("prerelease", True), ("published_at", None)):
            previous = self.release[key]
            self.release[key] = value
            self.check("published stable")
            self.release[key] = previous

    def test_tag_and_commit_are_independent_inputs(self):
        for tag in ("v2.11.0-rc1", "v02.11.0", "../v2.11.0"):
            self.check("stable vX.Y.Z", tag=tag)
        self.check("release tag mismatch", tag="v2.12.0")
        self.check("full lowercase commit", commit=COMMIT[:7])
        self.check("expected commit", commit="b" * 40)

    def test_asset_set_must_be_exact(self):
        a, b = self.release["assets"]
        for wrong in ([a], [b, b], [a, b, dict(name="extra")], [a, None]):
            self.release["assets"] = wrong
            self.check("expected exactly")

    def test_both_assets_require_uploaded_state_size_and_digest(self):
        for asset in self.release["assets"]:
            for field, value in (("state", "starter"), ("size", 0), ("digest", "sha256:" + "0" * 64)):
                previous = asset[field]
                asset[field] = value
                self.check(asset["name"])
                asset[field] = previous
        self.bundle.unlink()
        self.check("missing")

    def test_checksum_must_be_exact_even_if_its_own_digest_matches(self):
        for bad in (self.entry * 2, self.entry.replace(b"  ", b"  ../"), b"0" * 64 + self.entry[64:]):
            self.sums.write_bytes(bad)
            self.refresh_assets()
            self.check("single matching")

    def test_renaming_evidence_cannot_change_target(self):
        self.release["tag_name"] = "v2.12.0"
        self.bundle = self.bundle.rename(self.folder / "skill-lint-evidence-v2.12.0.skill")
        self.sums.write_bytes(self.entry.replace(b"v2.11.0", b"v2.12.0"))
        self.refresh_assets()
        self.check("folder does not match", tag="v2.12.0")

    def test_source_tree_is_checked_even_when_commit_matches(self):
        self.write_source(b"changed")
        self.check("source tree SHA-256 mismatch")
