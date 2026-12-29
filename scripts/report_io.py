"""Shared CLI output checks and per-file atomic UTF-8 report writes."""

import os
import re
import stat
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path


def safe_console():
    """Keep the terminal's encoding, escaping only unrepresentable characters."""
    if (hasattr(sys.stdout, "reconfigure")
            and getattr(sys.stdout, "errors", None) in ("strict", "surrogateescape")):
        sys.stdout.reconfigure(errors="backslashreplace")


def tool_version():
    """Read __version__ from this folder, also when a script here runs on its own."""
    try:
        source = Path(__file__).with_name("__init__.py").read_text(encoding="utf-8")
        return re.search(r'^__version__ = "([^"]+)"', source, re.MULTILINE).group(1)
    except (OSError, AttributeError):
        return "unknown"


def _destinations(inputs, reports, corpus=None, extensions=()):
    """Check every pair before creating any temporary file."""
    checked = {}
    existing = []
    for kind, name in reports.items():
        if name is None:
            continue
        path = Path(name)
        try:
            parent = path.parent.resolve(strict=True)
            output = parent / path.name
            if not parent.is_dir() or os.path.basename(name) in ("", ".", ".."):
                raise ValueError("expected a report filename")
            if os.name == "nt" and (":" in path.name or path.name.endswith((" ", "."))):
                raise ValueError("ambiguous Windows filename")
            if output in checked.values():
                raise ValueError("report paths must be distinct")
            if (corpus and output.suffix.lower() in extensions
                    and Path(corpus).resolve(strict=True) in output.parents):
                raise ValueError("save scannable reports outside the corpus")
            try:
                info = output.lstat()
            except FileNotFoundError:
                info = None
            if info is not None:
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("expected a regular file")
                if any(os.path.samestat(info, other) for other in existing):
                    raise ValueError("report paths must be distinct")
                existing.append(info)
            checked[kind] = output
        except (OSError, RuntimeError, ValueError) as exc:
            raise ValueError(f"cannot write {kind} report: {exc}") from exc

    if existing:
        for source in inputs:
            info = os.stat(source)
            if any(os.path.samestat(info, other) for other in existing):
                raise ValueError("report paths must differ from every input file")
    return checked


@contextmanager
def report_writers(inputs, reports, **options):
    """Stage all requested formats before replacing any destination."""
    paths = _destinations(inputs, reports, **options)
    staged = {}
    pending = set()
    try:
        with ExitStack() as stack:
            for kind, output in paths.items():
                staged[kind] = stack.enter_context(tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", newline="" if kind == "CSV" else None,
                    dir=str(output.parent), delete=False,
                ))
                pending.add(staged[kind].name)
            yield staged
        # Windows requires closing each temporary file before replacement.
        for kind, stream in staged.items():
            os.replace(stream.name, paths[kind])
            pending.remove(stream.name)
    finally:
        for name in pending:
            Path(name).unlink(missing_ok=True)
