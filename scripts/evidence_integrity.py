"""Cross-check the v2.9.1 evidence layout as data, without extracting any member."""

import hashlib
import json
import re
import stat
import zipfile

from .eval_mcp_rag import LABELS, _metrics
from .evidence_reports import validate_reports


# Bound work before decompressing a strict bundle or source archive.
MAX_MEMBERS = 10000
MAX_TOTAL = 128 * 1024 * 1024
MAX_JSON = 4 * 1024 * 1024
LOCKED = {"R1-internal.json", "R2-internal.json", "R3-internal.json",
          "final-reference.json", "official-validator-results-v2.json"}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _relative(name):
    _require(isinstance(name, str) and "\\" not in name and ":" not in name
             and not any(part in ("", ".", "..") for part in name.split("/")),
             "expected a relative archive path")
    return name


def check_layout(archive):
    entries = archive.infolist()
    _require(0 < len(entries) <= MAX_MEMBERS and sum(i.file_size for i in entries) <= MAX_TOTAL,
             "archive exceeds strict size limits or is empty")
    names = set()
    for entry in entries:
        name = _relative(entry.filename[:-1] if entry.is_dir() else entry.filename)
        _require(name == entry.orig_filename.rstrip("/") and name not in names,
                 "duplicate or ambiguous archive path")
        names.add(name)
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if entry.is_dir():
            _require(not entry.file_size and kind in (0, stat.S_IFDIR), "invalid directory")
        else:
            _require(kind in (0, stat.S_IFREG, stat.S_IFLNK), "unsupported archive entry")


def _digest(archive, path):
    digest = hashlib.sha256()
    with archive.open(path) as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _unique(pairs):
    obj = dict(pairs)
    _require(len(pairs) == len(obj), "duplicate JSON key")
    return obj


def _invalid_number(_):
    raise ValueError("non-finite JSON constant")


def _read_json(archive, path, expected=dict):
    entry = archive.getinfo(path)
    _require(entry.file_size <= MAX_JSON and not stat.S_ISLNK(entry.external_attr >> 16),
             "oversized or symbolic JSON entry")
    value = json.loads(archive.read(entry).decode("utf-8-sig"), object_pairs_hook=_unique,
                       parse_constant=_invalid_number)
    _require(isinstance(value, expected), "unexpected JSON structure in " + path)
    return value


def _check_corpus(archive, base, manifest, summary):
    samples = manifest.get("samples")
    _require(isinstance(samples, list) and samples and type(manifest.get("sample_count")) is int
             and manifest["sample_count"] == len(samples) == summary.get("samples"),
             "manifest sample count mismatch")
    ids = []
    expected = set()
    for sample in samples:
        _require(isinstance(sample, dict) and isinstance(sample.get("files"), list),
                 "invalid sample")
        prefix = _relative(sample.get("evaluation_path"))
        sample_id = sample.get("id")
        _require(sample_id == prefix.split("/")[0] and sample_id not in ids,
                 "ambiguous manifest sample ID")
        ids.append(sample_id)
        skill_hash = None
        for item in sample["files"]:
            _require(isinstance(item, dict), "invalid manifest member")
            name = _relative(item.get("path"))
            kind = item.get("type")
            member = base + prefix + "/" + name
            if kind == "directory":
                member += "/"
            _require(member not in expected, "duplicate manifest path")
            expected.add(member)
            info = archive.getinfo(member)
            if kind == "directory":
                continue
            link = stat.S_ISLNK(info.external_attr >> 16)
            _require(kind == ("symlink" if link else "file"), "manifest file type mismatch")
            if link:
                # Only inspect the stored target bytes. Never resolve a link.
                target = item.get("link_target")
                _require(isinstance(target, str) and info.file_size <= 4096
                         and archive.read(info) == target.encode("utf-8"), "link target mismatch")
                actual = hashlib.sha256(b"symlink\0" + target.encode("utf-8")).hexdigest()
            else:
                actual = _digest(archive, member)
                if name == "SKILL.md":
                    skill_hash = actual
            _require(actual == item.get("sha256"), "corpus SHA-256 mismatch for " + member)
        _require(skill_hash and skill_hash == sample.get("skill_md_sha256"),
                 "sample SKILL.md digest mismatch")
    _require(all(i.filename in expected for i in archive.infolist()
                 if not i.is_dir() and i.filename.startswith(base)), "unlisted corpus file")
    return ids


def _check_source(path, commit, tree, count):
    with zipfile.ZipFile(path) as source:
        check_layout(source)
        _require(source.comment == commit.encode("ascii"), "source ZIP commit mismatch")
        _require(len({name.split("/")[0] for name in source.namelist()}) == 1,
                 "expected a single source root")
        files = [i for i in source.infolist() if not i.is_dir()]
        _require(len(files) == count, "source file count mismatch")
        digest = hashlib.sha256()
        for entry in sorted(files, key=lambda i: i.filename):
            relative = _relative(entry.filename.partition("/")[2])
            row = relative + "\0" + _digest(source, entry) + "\n"
            digest.update(row.encode("utf-8"))
        _require(digest.hexdigest() == tree, "source tree SHA-256 mismatch")


def validate_integrity(archive, root, source_zip=None):
    refs = root + "/references/"
    summary = _read_json(archive, refs + "summary.json")
    verification = _read_json(archive, refs + "verification.json")
    commit = summary.get("target_commit")
    tree = summary.get("source_tree_sha256")
    count = summary.get("source_files_byte_identical")
    _require(isinstance(commit, str) and re.fullmatch("[0-9a-f]{40}", commit)
             and commit == summary.get("release_commit") == verification.get("target_commit"),
             "target commit mismatch")
    _require(isinstance(tree, str) and re.fullmatch("[0-9a-f]{64}", tree)
             and tree == verification.get("source_tree_sha256") and type(count) is int
             and count > 0 and count == verification.get("source_files"), "source metadata mismatch")
    if source_zip is not None:
        _check_source(source_zip, commit, tree, count)

    manifest = _read_json(archive, refs + "manifest.json")
    locked = _read_json(archive, refs + "judgments-lock.json")
    digest = _digest(archive, refs + "manifest.json")
    _require(digest == summary.get("manifest_sha256") == locked.get("manifest_sha256"),
             "manifest SHA-256 mismatch")
    files = locked.get("files")
    _require(isinstance(files, dict) and LOCKED <= files.keys(), "incomplete judgment lock")
    for name, expected in files.items():
        member = refs + _relative(name)
        _require(not stat.S_ISLNK(archive.getinfo(member).external_attr >> 16)
                 and _digest(archive, member) == expected, "locked file mismatch for " + name)

    ids = _check_corpus(archive, root + "/assets/corpus/", manifest, summary)
    frozen = verification.get("frozen_corpus")
    _require(isinstance(frozen, dict) and frozen.get("samples") == len(ids),
             "verification sample count mismatch")
    # Older bundles can omit the extra digests and evaluation reports.
    version = tuple(int(part) for part in summary["target"][1:].split("."))
    require_reports = version >= (2, 12, 1)
    for mode in ("single_file", "package_wide"):
        prefix = refs + mode.replace("_", "-") + "-"
        records = _read_json(archive, prefix + "scanner-records.json", list)
        report = _read_json(archive, prefix + "skill-lint.sarif")
        validate_reports(mode, records, report, summary, ids)
        _require(summary[mode]["total_findings"] == frozen.get(mode + "_findings")
                 and summary[mode]["sarif_sha256"] == frozen.get(mode + "_sarif_sha256"),
                 mode + " verification does not match summary")

        if require_reports or "records_sha256" in summary[mode]:
            _require(_digest(archive, prefix + "scanner-records.json")
                     == summary[mode].get("records_sha256"), mode + " records SHA-256 mismatch")

    if require_reports:
        _check_evaluations(archive, refs, summary)


def _evaluation_metrics(report, mode):
    # The CLI permits experiments, but release evidence uses a fixed policy.
    thresholds = report.get("thresholds")
    _require(thresholds == {"warn": 30, "block": 60}
             and all(type(value) is int for value in thresholds.values()),
             mode + " thresholds mismatch")
    cases = report.get("cases")
    _require(isinstance(cases, list) and cases, mode + " missing evaluation cases")
    for index, row in enumerate(cases):
        error = f"{mode} invalid evaluation case {index}"
        _require(isinstance(row, dict) and row.get("label") in LABELS, error)
        score = row.get("score")
        _require(type(score) is int and 0 <= score <= 100, error)
        decision = ("BLOCK" if score >= thresholds["block"] else
                    "WARN" if score >= thresholds["warn"] else "ALLOW")
        _require(row.get("decision") == decision, error)
    return _metrics(cases)


def _check_evaluations(archive, refs, summary):
    """Tie each evaluation to its policy, dataset and reported totals."""
    dataset = None
    for mode in ("mcp_rag_default", "mcp_rag_role_headers"):
        path = refs + mode.replace("_", "-") + ".json"
        section = summary.get(mode)
        report = _read_json(archive, path)
        _require(isinstance(section, dict)
                 and section.get("report_sha256") == _digest(archive, path),
                 mode + " report SHA-256 mismatch")
        digest = report.get("dataset_sha256")
        _require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest)
                 and digest == section.get("dataset_sha256")
                 and dataset in (None, digest), mode + " dataset mismatch")
        dataset = digest
        _require(report.get("warn_on_role_headers", False) is (mode == "mcp_rag_role_headers")
                 and report.get("warn_on_structured_markers", False) is False,
                 mode + " policy mismatch")
        # Python equality alone treats True, 1 and 1.0 as identical.
        expected = json.dumps(_evaluation_metrics(report, mode), sort_keys=True)
        for actual in (report.get("overall"), section.get("metrics")):
            _require(json.dumps(actual, sort_keys=True) == expected, mode + " metrics mismatch")
