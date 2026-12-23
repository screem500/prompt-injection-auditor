"""Exercise workspace ownership without collecting a network corpus."""
import contextlib
import io
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "verify_testset.py"


class TestsetWorkspace(unittest.TestCase):
    def test_import_and_help_have_no_side_effects(self):
        with patch("urllib.request.urlopen") as network, \
                patch("tempfile.TemporaryDirectory") as scratch, \
                patch("shutil.rmtree") as removal:
            module = runpy.run_path(str(SCRIPT))
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
                module["main"](["--help"])
            self.assertEqual(stop.exception.code, 0)
            network.assert_not_called()
            scratch.assert_not_called()
            removal.assert_not_called()

    def test_failed_download_cleans_only_the_new_directory(self):
        import verify_testset
        with tempfile.TemporaryDirectory() as parent, contextlib.ExitStack() as cleanup:
            cleanup.callback(os.chdir, Path.cwd())
            os.chdir(parent)
            marker = Path(parent) / "verify_build" / "corpus" / "keep.txt"
            marker.parent.mkdir(parents=True)
            marker.write_bytes(b"unrelated")
            real_temp = tempfile.TemporaryDirectory
            created = []

            def create(**kwargs):
                directory = real_temp(dir=parent, **kwargs)
                created.append(Path(directory.name))
                return directory

            with patch("tempfile.TemporaryDirectory", side_effect=create), \
                    patch.object(verify_testset, "fetch", side_effect=OSError("offline")), \
                    contextlib.redirect_stdout(io.StringIO()):
                for _ in range(2):
                    with self.assertRaisesRegex(OSError, "offline"):
                        verify_testset.main([])
            self.assertEqual(len(set(created)), 2)
            self.assertFalse(any(p.exists() for p in created))
            self.assertEqual(marker.read_bytes(), b"unrelated")
