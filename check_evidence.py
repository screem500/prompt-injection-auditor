#!/usr/bin/env python3
"""Check an evidence bundle without extracting it or executing samples."""

import argparse
import hashlib
import json
import re
import sys
import zipfile
import zlib

from scripts.evidence_integrity import check_layout, validate_integrity
from scripts.skill_lint import MAX_SKILL_BYTES, _direct_references, _frontmatter, _metadata


def read_index(archive, path):
    with archive.open(path) as stream:
        data = stream.read(MAX_SKILL_BYTES + 1)
    if len(data) > MAX_SKILL_BYTES:
        raise ValueError(f"{path} exceeds the index size limit")
    return data.decode("utf-8-sig")


def check_bundle(archive, *, strict=False, source_zip=None):
    strict = strict or source_zip is not None
    if strict:
        check_layout(archive)
    members = set(archive.namelist())
    roots = {name.partition("/")[0] for name in members}
    if len(roots) != 1 or len(members) != len(archive.infolist()):
        raise ValueError("expected one folder with unique archive entries")
    folder = roots.pop()
    summary = json.loads(read_index(archive, folder + "/references/summary.json"))
    target = summary.get("target") if isinstance(summary, dict) else None
    if not isinstance(target, str) or not re.fullmatch(r"v\d+\.\d+\.\d+", target):
        raise ValueError("summary.json must declare a target version like v2.9.0")
    expected = "skill-lint-evidence-" + target.replace(".", "-")
    problems = []
    if folder != expected:
        problems.append(f"expected top-level folder {expected}")

    lines = read_index(archive, folder + "/SKILL.md").splitlines()
    findings = []
    fields, start = _frontmatter(lines, findings)
    if fields is not None:
        _metadata(fields, folder, findings)
    if findings or not fields or "name" not in fields or fields["name"][0] != expected:
        problems.append(f"SKILL.md must have valid frontmatter with name {expected}")
    indexed = {
        path for _, path, _ in _direct_references(lines[start:], start)
        if path.startswith("references/")
    }
    for path in sorted(indexed):
        if folder + "/" + path not in members:
            problems.append(f"SKILL.md references missing {path}")

    # v2.9.0 introduced separate single-file and package-wide reports.
    version = tuple(map(int, target[1:].split(".")))
    modes = ("single_file", "package_wide") if version >= (2, 9, 0) else ("",)
    for mode in modes:
        section = summary.get(mode) if mode else summary
        prefix = mode.replace("_", "-") + "-" if mode else ""
        records = f"references/{prefix}scanner-records.json"
        sarif = f"references/{prefix}skill-lint.sarif"
        for path in (records, sarif):
            if path not in indexed:
                problems.append(f"SKILL.md must index {path}")
        if folder + "/" + sarif not in members:
            continue
        digest = hashlib.sha256()
        with archive.open(folder + "/" + sarif) as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
        if not isinstance(section, dict) or section.get("sarif_sha256") != digest.hexdigest():
            problems.append(f"{sarif} SHA-256 disagrees with summary.json")
    if strict and not problems:
        if version < (2, 9, 1):
            raise ValueError("strict verification requires the v2.9.1 or newer evidence layout")
        validate_integrity(archive, folder, source_zip)
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", help="Local .skill evidence archive")
    parser.add_argument("--strict", action="store_true",
                        help="Verify corpus, judgments, scanner records and release metadata (v2.9.1+)")
    parser.add_argument("--source-zip", metavar="ZIP",
                        help="Also verify the GitHub source ZIP commit and file hashes (implies --strict)")
    args = parser.parse_args(argv)
    try:
        with zipfile.ZipFile(args.bundle) as archive:
            problems = check_bundle(archive, strict=args.strict, source_zip=args.source_zip)
    except (OSError, KeyError, ValueError, RuntimeError, zipfile.BadZipFile, EOFError, zlib.error) as error:
        problems = [str(error)]
    for problem in problems:
        print(f"check_evidence: {problem}", file=sys.stderr)
    if problems:
        return 1
    detail = " (strict + source)" if args.source_zip else " (strict)" if args.strict else ""
    print("check_evidence: OK" + detail)
    return 0


if __name__ == "__main__":
    sys.exit(main())
