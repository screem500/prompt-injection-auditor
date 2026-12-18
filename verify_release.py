#!/usr/bin/env python3
"""Verify downloaded release assets against GitHub metadata and a trusted tag SHA.

Obtain the metadata and resolved commit independently of the assets. This
offline check never extracts files or executes code from either archive.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile
import zlib

from check_evidence import check_bundle
from scripts.evidence_integrity import _invalid_number, _unique


SUMS = "SHA256SUMS.txt"
LAST_MUTABLE = (2, 11, 0)


def check_metadata(release, tag, allow_legacy, draft):
    if not re.fullmatch(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", tag):
        raise ValueError("expected a stable vX.Y.Z tag")
    if not isinstance(release, dict) or release.get("tag_name") != tag:
        raise ValueError("release tag mismatch")
    if draft:
        if (release.get("draft") is not True or release.get("prerelease") is not False
                or "published_at" not in release or release["published_at"] is not None):
            raise ValueError("expected an unpublished stable draft")
    elif (release.get("draft") is not False or release.get("prerelease") is not False
          or not isinstance(release.get("published_at"), str) or not release["published_at"]):
        raise ValueError("expected a published stable release")
    elif release.get("immutable") is not True:
        version = tuple(map(int, tag[1:].split(".")))
        if not (allow_legacy and release.get("immutable") is False and version <= LAST_MUTABLE):
            raise ValueError("release is not confirmed immutable")

    bundle = f"skill-lint-evidence-{tag}.skill"
    assets = release.get("assets")
    if (not isinstance(assets, list) or len(assets) != 2
            or not all(isinstance(a, dict) and isinstance(a.get("name"), str) for a in assets)
            or {a["name"] for a in assets} != {SUMS, bundle}):
        raise ValueError(f"expected exactly {SUMS} and {bundle} on the release")
    return bundle, {a["name"]: a for a in assets}


def check_asset(path, metadata):
    if metadata.get("state") != "uploaded":
        raise ValueError(f"{path.name} is not uploaded")
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing or non-regular file {path.name}")
    size = metadata.get("size")
    if type(size) is not int or size <= 0 or path.stat().st_size != size:
        raise ValueError(f"{path.name} size mismatch")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    if metadata.get("digest") != "sha256:" + digest.hexdigest():
        raise ValueError(f"{path.name} GitHub SHA-256 mismatch")
    return digest.hexdigest()


def verify(args):
    if not re.fullmatch("[0-9a-f]{40}", args.commit):
        raise ValueError("expected the full lowercase commit SHA")
    release = json.loads(args.release_json.read_text(encoding="utf-8-sig"),
                         object_pairs_hook=_unique, parse_constant=_invalid_number)
    name, assets = check_metadata(release, args.tag, args.allow_legacy, args.draft)
    bundle = args.assets_dir / name
    sums = args.assets_dir / SUMS
    digest = check_asset(bundle, assets[name])
    check_asset(sums, assets[SUMS])
    expected = f"{digest}  {name}\n".encode("ascii")
    with sums.open("rb") as stream:
        if stream.read(len(expected) + 1) != expected:
            raise ValueError("expected a single matching SHA256SUMS.txt entry")

    with zipfile.ZipFile(args.source_zip) as source:
        if source.comment != args.commit.encode("ascii"):
            raise ValueError("source ZIP differs from the expected commit")
    with zipfile.ZipFile(bundle) as archive:
        # The strict checker also binds the folder to the summary target
        # and the source ZIP to the recorded commit and tree digest.
        folder = "skill-lint-evidence-" + args.tag.replace(".", "-")
        if folder + "/SKILL.md" not in archive.namelist():
            raise ValueError("evidence folder does not match release tag")
        problems = check_bundle(archive, source_zip=args.source_zip)
        if problems:
            raise ValueError(problems[0])
    if args.draft:
        policy = "draft only"
    else:
        policy = "immutable" if release["immutable"] else "legacy mutable"
    print(f"verify_release: OK ({policy}) {args.tag} {args.commit} {name} sha256:{digest}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True, help="Independently resolved commit SHA")
    parser.add_argument("--source-zip", type=Path, required=True)
    parser.add_argument("--release-json", type=Path, required=True, help="GitHub REST release response")
    parser.add_argument("--assets-dir", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--allow-legacy", action="store_true",
                      help="Permit mutable releases through v2.11.0 only")
    mode.add_argument("--draft", action="store_true",
                      help="Preflight an unpublished draft by release ID before publication")
    try:
        verify(parser.parse_args(argv))
    except (OSError, KeyError, ValueError, RuntimeError, zipfile.BadZipFile, EOFError, zlib.error) as error:
        print(f"verify_release: {str(error)!r}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
