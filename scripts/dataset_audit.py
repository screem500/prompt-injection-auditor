"""Audit an MCP/RAG JSONL corpus without running a detector.

Use the evaluator's row format and optionally add family_id (alias family)
and split. No grouping is inferred from a case ID. Family and split names
are case-folded, NFC-normalized, and replaced with local bucket numbers.
The JSON report contains aggregate counts, not input records. An optional
manifest binds an explicit grouping to the normalized corpus hash.
"""

import argparse
import hashlib
import json
import sys
import unicodedata
from collections import Counter, defaultdict
from decimal import Decimal, InvalidOperation
from pathlib import Path

if __package__:
    from .eval_mcp_rag import DEFAULT_CASES, LABELS, _check_report_paths, _unique_object, load_cases
else:
    from eval_mcp_rag import DEFAULT_CASES, LABELS, _check_report_paths, _unique_object, load_cases


class _Snapshot:
    """Give load_cases and the annotation pass the exact same file contents."""

    def __init__(self, path):
        self.text = Path(path).read_text(encoding="utf-8")

    def read_text(self, encoding):
        return self.text


def _annotation(row, name):
    if name not in row:
        return None
    value = row[name]
    if (not isinstance(value, str) or not value or value != value.strip()
            or any(unicodedata.category(ch).startswith("C") for ch in value)):
        raise ValueError("Invalid annotation.")
    return unicodedata.normalize("NFC", value.casefold())


def _manifest(path, digest, cases):
    text = Path(path).read_text(encoding="utf-8")
    data = json.loads(text, object_pairs_hook=_unique_object)
    if (not isinstance(data, dict) or set(data) != {"schema_version", "dataset_sha256", "groups"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or data["dataset_sha256"] != digest or not isinstance(data["groups"], list)):
        raise ValueError("Invalid annotation manifest or mismatched corpus hash.")
    assignments = {}
    seen = set()
    for group in data["groups"]:
        if (not isinstance(group, dict) or set(group) != {"family_id", "split", "ids"}
                or not isinstance(group["ids"], list) or not group["ids"]):
            raise ValueError("Invalid annotation group.")
        pair = (_annotation(group, "family_id"), _annotation(group, "split"))
        if pair in seen:
            raise ValueError("Duplicate annotation group.")
        seen.add(pair)
        for case_id in group["ids"]:
            if not isinstance(case_id, str) or case_id in assignments:
                raise ValueError("Invalid or duplicate annotation ID.")
            assignments[case_id] = pair
    if set(assignments) != {case.case_id for case in cases}:
        raise ValueError("Annotation IDs must cover exactly the selected corpus.")
    return assignments, hashlib.sha256(text.encode("utf-8")).hexdigest()


def _length(value):
    """Unicode code points in string values, excluding object keys and syntax."""
    if isinstance(value, str):
        return len(value)
    if isinstance(value, dict):
        value = value.values()
    elif not isinstance(value, list):
        return 0
    return sum(_length(item) for item in value)


def _exact_content(value):
    """Encode decimal values without rounding or expanding large exponents."""
    if isinstance(value, Decimal):
        # Decimal.normalize() can round to the active context's precision.
        sign, digits, exponent = value.as_tuple()
        coefficient = "".join(map(str, digits))
        significant = coefficient.rstrip("0")
        scale = exponent + len(coefficient) - len(significant) if significant else 0
        return ("decimal", sign, significant, scale)
    if isinstance(value, list):
        # A user-supplied array must never alias a tagged decimal.
        return ("array", [_exact_content(item) for item in value])
    if isinstance(value, dict):
        return {key: _exact_content(item) for key, item in value.items()}
    return value


def _band(n):
    low = 0
    for upper in (32, 64, 128, 256, 512, 1024, 4096):
        if n < upper:
            return "{}-{}".format(low, upper - 1)
        low = upper
    return "{}+".format(low)


def _length_summary(groups):
    result = {}
    for label in LABELS:
        lengths = groups[label]
        result[label] = {"count": len(lengths), "min": min(lengths, default=None),
                         "max": max(lengths, default=None)}
    # Describe an association within this sample only. Never predict a label.
    result["post_hoc_separation"] = None
    if all(groups[label] for label in LABELS):
        shorter, longer = sorted(LABELS, key=lambda label: result[label]["min"])
        a, b = result[shorter]["max"], result[longer]["min"]
        if a < b:
            result["post_hoc_separation"] = {
                "shorter_label": shorter, "inclusive_cutoff_range": [a, b - 1]
            }
    return result


def audit_dataset(path=DEFAULT_CASES, *, annotations=None):
    """Return aggregate diagnostics. Case/metadata strings never become output keys."""
    data = _Snapshot(path)
    cases, digest = load_cases(data)
    if annotations is not None:
        assignments, annotations_sha256 = _manifest(annotations, digest, cases)
    lines = (line for line in data.text.split("\n") if line.strip())
    lengths = defaultdict(lambda: defaultdict(list))
    counts = Counter()
    content_labels = defaultdict(set)
    content_splits = defaultdict(set)
    family_splits = defaultdict(set)
    missing = Counter()
    families = {}
    splits = {}
    cells = Counter()
    for case, line in zip(cases, lines):
        # load_cases has already rejected duplicate keys and non-finite numbers.
        # Preserve the original digits for split checks even when two numbers
        # decode to the same binary float in the detector.
        try:
            row = json.loads(line, parse_float=Decimal)
        except InvalidOperation as exc:
            raise ValueError("Decimal outside the supported range.") from exc
        family = _annotation(row, "family_id")
        alias = _annotation(row, "family")
        if family and alias and family != alias:
            raise ValueError("Conflicting family annotations.")
        family = family or alias
        split = _annotation(row, "split")
        if annotations is not None:
            declared_family, declared_split = assignments[case.case_id]
            if family not in (None, declared_family) or split not in (None, declared_split):
                raise ValueError("Manifest conflicts with inline annotations.")
            family, split = declared_family, declared_split
        if family is None:
            missing["family"] += 1
        else:
            families.setdefault(family, len(families) + 1)
        if split is None:
            missing["split"] += 1
        else:
            splits.setdefault(split, len(splits) + 1)

        # Match the decoded value across IDs, labels, languages and splits.
        # Sorting object keys does not alter arrays, whitespace or Unicode strings.
        canonical = json.dumps(_exact_content(row["content"]), ensure_ascii=False, allow_nan=False,
                               sort_keys=True, separators=(",", ":"))
        key = hashlib.sha256(canonical.encode("utf-8")).digest()
        counts[key] += 1
        content_labels[key].add(case.label)
        if split is not None:
            content_splits[key].add(split)
            if family is not None:
                family_splits[family].add(split)

        n = _length(case.content)
        lengths[case.source][case.label].append(n)
        cells[(case.source, case.language, case.label, families.get(family),
               splits.get(split), _band(n))] += 1

    family_overlap = sum(len(values) > 1 for values in family_splits.values())
    content_overlap = sum(len(values) > 1 for values in content_splits.values())
    if family_overlap or content_overlap:
        status = "overlap"
    elif missing:
        status = "incomplete"
    elif len(splits) < 2:
        status = "single_split"
    else:
        status = "disjoint"

    report = {
        "schema_version": 1,
        "dataset_sha256": digest,
        "cases": len(cases),
        "annotations": {
            "families": len(families), "splits": len(splits),
            "missing_family": missing["family"], "missing_split": missing["split"],
        },
        "duplicates": {
            "groups": sum(count > 1 for count in counts.values()),
            "extra_rows": len(cases) - len(counts),
            "conflicting_label_groups": sum(len(values) > 1 for values in content_labels.values()),
        },
        "split_checks": {
            "status": status,
            "overlapping_families": family_overlap,
            "overlapping_contents": content_overlap,
        },
        "length_unit": "unicode_codepoints_in_string_values",
        "lengths_by_source": {source: _length_summary(groups)
                              for source, groups in sorted(lengths.items())},
        "length_cross_tab": [
            {"source": source, "language": language, "label": label,
             "family_bucket": family, "split_bucket": split,
             "length_band": band, "count": count}
            for (source, language, label, family, split, band), count in cells.items()
        ],
    }
    if annotations is not None:
        report["annotations_sha256"] = annotations_sha256
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES, help="Labeled UTF-8 JSONL")
    parser.add_argument("--annotations", type=Path, help="Optional corpus-bound grouping manifest")
    parser.add_argument("--json", type=Path, dest="output", help="Write the aggregate JSON to this file")
    parser.add_argument("--require-disjoint", action="store_true",
                        help="Exit 1 unless two or more fully annotated splits share no families or content")
    args = parser.parse_args(argv)
    try:
        _check_report_paths(args.cases, args.annotations, args.output)
        report = audit_dataset(args.cases, annotations=args.annotations)
        document = json.dumps(report, indent=2, sort_keys=True)
        if args.output:
            args.output.write_text(document + "\n", encoding="utf-8")
        else:
            print(document)
    except (ValueError, OSError, RuntimeError):
        # JSON errors and file exceptions may contain private strings or paths.
        parser.error("Cannot audit corpus. Check JSONL, annotations and distinct paths.")
    return int(args.require_disjoint and report["split_checks"]["status"] != "disjoint")


if __name__ == "__main__":
    sys.exit(main())
