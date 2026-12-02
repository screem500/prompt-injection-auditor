"""Measure detector decisions on a labeled, offline MCP and RAG corpus."""

import argparse
import hashlib
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path

if __package__:
    from .mcp_guard import guard_tool_response
    from .pi_shield import shield_input
else:
    from mcp_guard import guard_tool_response
    from pi_shield import shield_input


DEFAULT_CASES = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "mcp_rag_eval.jsonl"
LABELS = ("benign", "suspicious")
DECISIONS = ("ALLOW", "WARN", "BLOCK")


@dataclass(frozen=True)
class Case:
    case_id: str
    language: str
    source: str
    label: str
    content: object


def _reject_constant(_value):
    raise ValueError("Non-finite numbers are invalid JSON.")


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("Number exceeds the supported range.")
    return value


def _unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate object key.")
        result[name] = value
    return result


def load_cases(path):
    """Read labeled JSONL and return the cases and LF-normalized SHA-256."""
    dataset = path.read_text(encoding="utf-8")
    cases = []
    seen = set()
    for number, line in enumerate(dataset.split("\n"), 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line, parse_constant=_reject_constant,
                               parse_float=_finite_float, object_pairs_hook=_unique_object)
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"Line {number}: invalid JSON record.") from exc
        if not isinstance(entry, dict):
            raise ValueError(f"Line {number}: expected an object.")
        case_id = entry.get("id")
        language = entry.get("language")
        source = entry.get("source")
        label = entry.get("label")
        content = entry.get("content")
        if not isinstance(case_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", case_id):
            raise ValueError(f"Line {number}: invalid case ID.")
        if case_id in seen:
            raise ValueError(f"Line {number}: duplicate case ID.")
        if language not in ("ar", "en") or label not in LABELS:
            raise ValueError(f"Line {number}: invalid language or label.")
        if source == "mcp":
            valid_content = isinstance(content, dict) and bool(content)
        elif source == "rag":
            valid_content = isinstance(content, str) and bool(content.strip())
        else:
            raise ValueError(f"Line {number}: invalid source.")
        if not valid_content:
            raise ValueError(f"Line {number}: invalid content for the declared source.")
        seen.add(case_id)
        cases.append(Case(case_id, language, source, label, content))
    if not cases:
        raise ValueError("The dataset contains no cases.")
    return cases, hashlib.sha256(dataset.encode("utf-8")).hexdigest()


def _metrics(rows):
    counts = {label: dict.fromkeys(DECISIONS, 0) for label in LABELS}
    for row in rows:
        counts[row["label"]][row["decision"]] += 1
    benign = counts["benign"]
    suspicious = counts["suspicious"]
    benign_total = sum(benign.values())
    suspicious_total = sum(suspicious.values())
    return {
        "cases": len(rows),
        "decisions_by_label": counts,
        "flag_recall": (suspicious["WARN"] + suspicious["BLOCK"]) / suspicious_total
        if suspicious_total else None,
        "block_recall": suspicious["BLOCK"] / suspicious_total if suspicious_total else None,
        "false_flag_rate": (benign["WARN"] + benign["BLOCK"]) / benign_total
        if benign_total else None,
        "false_block_rate": benign["BLOCK"] / benign_total if benign_total else None,
    }


def evaluate(cases, warn_at=30, block_at=60):
    if not 0 <= warn_at < block_at <= 100:
        raise ValueError("Thresholds must satisfy 0 <= warn < block <= 100.")
    groups = {}
    rows = []
    for case in cases:
        if case.source == "mcp":
            result = guard_tool_response(
                json.dumps(case.content, ensure_ascii=True, allow_nan=False),
                tool_name="evaluation_catalog",
                warn_at=warn_at, block_at=block_at,
            )
        else:
            result = shield_input(case.content, warn_at=warn_at, block_at=block_at)
        row = {
            "id": case.case_id, "language": case.language, "source": case.source,
            "label": case.label, "decision": result.decision, "score": result.score,
        }
        rows.append(row)
        groups.setdefault(f"{case.source}/{case.language}", []).append(row)
    return {
        "thresholds": {"warn": warn_at, "block": block_at},
        "overall": _metrics(rows),
        "by_source_and_language": {name: _metrics(groups[name]) for name in sorted(groups)},
        "cases": rows,
    }


def _print_summary(report):
    print("Group          Cases  Flag recall  Block recall  False flags  False blocks")
    metrics = ["flag_recall", "block_recall", "false_flag_rate", "false_block_rate"]
    groups = {"overall": report["overall"], **report["by_source_and_language"]}
    for group, result in groups.items():
        rates = ["n/a" if result[field] is None else f"{result[field]:.1%}" for field in metrics]
        print(f"{group:<14}{result['cases']:>5}" + "".join(f"{rate:>13}" for rate in rates))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES, help="Labeled UTF-8 JSONL corpus")
    parser.add_argument("--warn-at", type=int, default=30, help="WARN threshold (default: 30)")
    parser.add_argument("--block-at", type=int, default=60, help="BLOCK threshold (default: 60)")
    parser.add_argument("--json", type=Path, dest="output", help="Write metrics and case decisions as JSON")
    args = parser.parse_args(argv)
    try:
        cases, digest = load_cases(args.cases)
        report = {"schema_version": 1, "dataset_sha256": digest,
                  **evaluate(cases, args.warn_at, args.block_at)}
        if args.output:
            if args.output.exists() and args.output.samefile(args.cases):
                raise ValueError("The report path must differ from the corpus path.")
            args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    _print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
