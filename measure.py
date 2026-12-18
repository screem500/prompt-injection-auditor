"""Replay the v2.10.0 channel comparison against verified source bytes.

Use a trusted copy of this runner with python -IB measure.py --source-zip ZIP
or --source DIR (a clean Git checkout, default current directory).
The pins belong to the measured release, not to the runner's release.
"""

import sys

if __name__ == "__main__" and not sys.flags.isolated:
    raise SystemExit("Use python -IB measure.py to isolate project imports.")

import argparse
import hashlib
import io
import json
import os
import stat
import subprocess
import tempfile
import zipfile
import zlib
from collections import Counter
from pathlib import Path


REVISION = "b42b5c5eabc17cbbf72de3333ec94bf40d3fa101"
TREE = "2d1d8472b7a94c8f152d794ad9c529d7f466e913c78808226669d10a24cb12b1"
FIXTURE = "tests/fixtures/mcp_rag_eval.jsonl"
DATA = "dd5e1136f338b4fab737641516138bbad9f0cdcaa3949a16e62265b3fd7c09ae"
FILE_COUNT = 74
MAX_BYTES = 8 * 1024 * 1024
TOOL = "evaluation_catalog"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _check(condition, message):
    if not condition:
        raise ValueError(message)


def _read_archive(data):
    """No archive member is extracted, interpreted or imported here."""
    _check(len(data) <= MAX_BYTES, "Source archive too large.")
    files = {}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        revision = archive.comment.decode("ascii")
        _check(revision == REVISION, "Source commit mismatch.")
        root = None
        budget = MAX_BYTES
        names = set()
        for info in archive.infolist():
            name = info.filename
            parts = name.rstrip("/").split("/")
            if root is None:
                root = parts[0]
            _check(info.orig_filename == name and "\\" not in name and ":" not in name
                   and all(part not in ("", ".", "..") for part in parts)
                   and parts[0] == root and name not in names
                   and stat.S_IFMT(info.external_attr >> 16) in
                   (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG),
                   "Unexpected archive member.")
            names.add(name)
            if info.is_dir():
                continue
            budget -= info.file_size
            _check(len(parts) > 1 and budget >= 0 and len(files) < FILE_COUNT,
                   "Unexpected source layout or size.")
            files["/".join(parts[1:])] = archive.read(info)
    # RELEASING.md uses Git blob bytes, without the archive's root directory.
    manifest = hashlib.sha256()
    for path, content in sorted(files.items()):
        manifest.update(path.encode() + b"\0" + _sha(content).encode() + b"\n")
    digest = manifest.hexdigest()
    _check(len(files) == FILE_COUNT and digest == TREE, "Source tree mismatch.")
    _check(_sha(files[FIXTURE]) == DATA, "Fixture mismatch.")
    return files, {"revision": revision, "tree_sha256": digest, "files": len(files)}


def _git(root, *args):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", *args], cwd=str(root), env=env, stderr=subprocess.PIPE,
        timeout=30)


def _check_checkout(root):
    _check(not _git(root, "rev-parse", "--show-prefix").strip(), "Expected checkout root.")
    _check(_git(root, "rev-parse", "HEAD").strip().decode("ascii") == REVISION,
           "Checkout HEAD mismatch.")
    _check(not _git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all",
                    "--ignore-submodules=none"), "Checkout is not clean.")


def _checkout(root):
    _check_checkout(root)
    files, proof = _read_archive(_git(root, "-c", "core.autocrlf=false", "archive", "--format=zip", "--prefix=src/", REVISION))
    # Read every tracked path as well. Git status can skip files with index flags.
    for path, expected in files.items():
        actual = root / path
        _check(actual.is_file() and not actual.is_symlink()
               and actual.resolve() == actual, "Source file redirected.")
        with actual.open("rb") as stream:
            data = stream.read(2 * len(expected) + 1)
        _check(data == expected or (b"\0" not in expected
                                    and data == expected.replace(b"\n", b"\r\n")),
               "Working copy bytes differ from pinned source.")
    _check_checkout(root)
    return files, dict(proof, kind="git")


def _load_source(source, source_zip):
    if source_zip is None:
        return _checkout(source.resolve())
    with source_zip.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    files, proof = _read_archive(data)
    return files, dict(proof, kind="source_zip", archive_sha256=_sha(data))


def _reverse_keys(value):
    if isinstance(value, dict):
        return {k: _reverse_keys(value[k]) for k in reversed(value)}
    if isinstance(value, list):
        return [_reverse_keys(item) for item in value]
    return value


def _wire(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False)


def _details(result):
    return {"decision": result.decision, "score": result.score,
            "findings": result.findings, "notes": result.notes,
            "sanitized_sha256": _sha(result.sanitized.encode())}


def _canonical_wrapped_json(text):
    # Compare the entire envelope, but ignore object member order inside it.
    first, rest = text.split("\n", 1)
    body, last = rest.rsplit("\n", 1)
    return first, json.dumps(json.loads(body), sort_keys=True, allow_nan=False), last


def _key_audit(cases, guard, policy):
    rows = []
    unchanged = []
    for case in cases:
        a = _wire(case.content)
        b = _wire(_reverse_keys(case.content))
        if a == b:
            unchanged.append(case.case_id)
            continue
        first, second = [guard(s, tool_name=TOOL, **policy) for s in (a, b)]
        diffs = [k for k in ("decision", "score", "findings", "notes", "sanitized")
                 if getattr(first, k) != getattr(second, k)]
        if _canonical_wrapped_json(first.sanitized) != _canonical_wrapped_json(second.sanitized):
            diffs.append("sanitized_semantic")
        rows.append({"id": case.case_id, "before_sha256": _sha(a.encode()),
                     "after_sha256": _sha(b.encode()), "changed_fields": diffs})
    counts = Counter(field for row in rows for field in row["changed_fields"])
    return {"all_mcp_rows": len(cases), "actually_reordered": len(rows),
            "unchanged_ids": unchanged, "compared": rows,
            **{field + "_changes": counts[field] for field in
               ("decision", "score", "findings", "notes", "sanitized", "sanitized_semantic")}}


def _channel_audit(cases, guard, shield, policy):
    rows = []
    for case in cases:
        if case.label != "benign":
            continue
        text = case.content
        if case.source == "mcp":
            blocks = case.content.get("content", [])
            if len(blocks) != 1 or blocks[0].get("type") != "text":
                continue
            text = blocks[0]["text"]
        plain = {"content": [{"type": "text", "text": text}]}
        structured = {"structuredContent": {"summary": text}}
        channels = {
            "rag": _details(shield(text, **policy)),
            "mcp_text": _details(guard(_wire(plain), tool_name=TOOL, **policy)),
            "mcp_structured_summary": _details(guard(_wire(structured), tool_name=TOOL, **policy)),
        }
        rows.append({"id": case.case_id, "language": case.language,
                     "decisions": [x["decision"] for x in channels.values()],
                     "mentions_xml": "xml" in text.lower(),
                     "literal_assistant_tag": "<assistant>" in text,
                     "channels": channels})
    return rows


def _measure(snapshot, proof):
    # This is a one-shot isolated process, with no checkout on its import path.
    _check(sys.flags.isolated and not any(k == "scripts" or k.startswith("scripts.")
                                          for k in sys.modules), "Require fresh isolated Python.")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(snapshot))
    from scripts.eval_mcp_rag import evaluate, load_cases
    from scripts.mcp_guard import guard_tool_response
    from scripts.pi_shield import shield_input

    cases, digest = load_cases(snapshot / FIXTURE)
    _check(digest == DATA, "Loaded fixture mismatch.")
    mcp = [c for c in cases if c.source == "mcp"]
    report = {
        "schema_version": 2, "source": proof, "target_revision": proof["revision"],
        "fixture_sha256": digest, "original_rows": len(cases),
        "runner_sha256": _sha(Path(__file__).read_bytes()),
        "python": sys.version.split()[0], "warn_at": 30, "block_at": 60,
        "channel_functions": {"rag": "shield_input", "mcp_text": "guard_tool_response",
                              "mcp_structured_summary": "guard_tool_response"},
        "scope": "Development data. The channels vary detector policy as well as encoding.",
        "runs": {},
    }
    for option in (False, True):
        policy = dict(warn_at=30, block_at=60, warn_on_role_headers=option)
        rows = _channel_audit(cases, guard_tool_response, shield_input, policy)
        report["runs"]["role_headers" if option else "default"] = {
            "original": evaluate(cases, **policy)["overall"],
            "benign_channel_comparison": rows,
            "benign_different_decisions": sum(len(set(row["decisions"])) > 1 for row in rows),
            "mcp_reversed_keys": _key_audit(mcp, guard_tool_response, policy),
        }
    return report


def run(source, source_zip):
    files, proof = _load_source(source, source_zip)
    # Only the verified Python sources and test data are written. Ignored
    # files, caches, and changes after verification cannot alter this run.
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory)
        for name, data in files.items():
            if name == FIXTURE or (name.startswith("scripts/") and name.endswith(".py")):
                target = snapshot / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
        result = _measure(snapshot, proof)
    if source_zip is None:
        _check_checkout(source.resolve())
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--source", type=Path, default=Path.cwd(), help="Clean v2.10.0 Git checkout")
    group.add_argument("--source-zip", type=Path, help="GitHub source ZIP for v2.10.0")
    args = parser.parse_args()
    try:
        result = run(args.source, args.source_zip)
    except (OSError, subprocess.SubprocessError, zipfile.BadZipFile, zlib.error,
            ValueError, RuntimeError, ImportError) as exc:
        reason = str(exc) if type(exc) is ValueError else "Source verification or replay failed."
        parser.error(reason)
    print(json.dumps(result, ensure_ascii=True, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
