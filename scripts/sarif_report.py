"""Serialize static scanner findings for consumers of SARIF 2.1.0."""

import json
import os
from pathlib import Path, PurePosixPath
from urllib.parse import quote

if __package__:
    from .rule_help import describe
else:
    from rule_help import describe


_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SOURCE_BASE = "%SRCROOT%"
_LEVELS = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
_LEVEL_RANK = {"note": 0, "warning": 1, "error": 2}
# GitHub code scanning sorts by this number: 9.0 and up is critical, 7.0 high,
# 4.0 medium and below that low.
_SECURITY_SEVERITY = {"Critical": 9.5, "High": 8.0, "Medium": 5.5, "Low": 3.0}


def _source_uri(target_path, source_root):
    # Normalize parent segments while retaining the path by which the input
    # was reached. Resolving symlinks here could expose a private path.
    target = Path(os.path.abspath(target_path))
    root = Path(os.path.abspath(source_root if source_root is not None else os.curdir))
    try:
        relative = target.relative_to(root)
    except ValueError:
        if source_root is not None:
            raise ValueError("The SARIF target must be inside its source root.") from None
        relative = Path(target.name)
    if not relative.parts:
        raise ValueError("The SARIF target must identify a source file.")
    return quote(relative.as_posix(), safe="/")


def _finding_uri(target_uri, finding):
    package_path = finding.get("package_path")
    if not package_path:
        return target_uri
    relative = PurePosixPath(package_path)
    if relative.is_absolute() or ".." in relative.parts or not relative.parts:
        raise ValueError("A package finding must stay beneath the audited package.")
    encoded = quote(relative.as_posix(), safe="/")
    if "/" not in target_uri:
        return encoded
    return target_uri.rsplit("/", 1)[0] + "/" + encoded


def _location(uri, line=None):
    location = {"artifactLocation": {"uri": uri, "uriBaseId": _SOURCE_BASE}}
    if line is not None:
        location["region"] = {"startLine": line}
    return {"physicalLocation": location}


def build_sarif(target_path, findings, *, tool_name="Prompt Injection Auditor", source_root=None,
                version=None):
    """Build a report from trusted rule IDs and titles and their source lines.

    Relative artifact URIs use the current directory or an explicit source
    root. Targets outside the default root are represented by their basename.
    Detailed evidence, excerpts, and recommended fixes are omitted from the
    report, which may be uploaded to a remote code-scanning service.
    """
    return build_sarif_run([(target_path, findings)], tool_name=tool_name,
                           source_root=source_root, version=version)


def build_sarif_run(scans, *, tool_name="Prompt Injection Auditor", source_root=None, version=None):
    """Build one run from several (target path, findings) pairs."""
    descriptors = {}
    results = []
    for target_path, findings in scans:
        uri = _source_uri(target_path, source_root)
        for finding in findings:
            _describe_rule(descriptors, finding)
            results.append(_result(uri, finding))

    rule_ids = sorted(descriptors)
    rule_indices = {rule_id: index for index, rule_id in enumerate(rule_ids)}
    for result in results:
        result["ruleIndex"] = rule_indices[result["ruleId"]]
    driver = {"name": tool_name, "rules": [descriptors[rule_id] for rule_id in rule_ids]}
    if version is not None:
        driver["version"] = version
        driver["informationUri"] = "https://github.com/screem500/prompt-injection-auditor"
    run = {
        "tool": {"driver": driver},
        "columnKind": "unicodeCodePoints",
        # SARIF permits withholding the original absolute checkout path.
        "originalUriBaseIds": {_SOURCE_BASE: {"description": {"text": "Report source root."}}},
        "results": results,
    }
    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }


def _describe_rule(descriptors, finding):
    """Add the finding's rule, or raise its level when it was seen lower before."""
    rule_id = finding["id"]
    level = _LEVELS.get(finding["severity"], "note")
    score = _SECURITY_SEVERITY.get(finding["severity"], 0.0)
    rule = descriptors.get(rule_id)
    if rule is None:
        rule = {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": finding["title"]},
            "defaultConfiguration": {"level": level},
            "properties": {"tags": ["security", "prompt-injection"], "security-severity": f"{score:.1f}"},
        }
        rule.update(describe(rule_id))
        descriptors[rule_id] = rule
        return
    if _LEVEL_RANK[level] > _LEVEL_RANK[rule["defaultConfiguration"]["level"]]:
        rule["defaultConfiguration"]["level"] = level
    if score > float(rule["properties"]["security-severity"]):
        rule["properties"]["security-severity"] = f"{score:.1f}"


def _result(uri, finding):
    lines = sorted({
        line for line in finding.get("lines", ()) if type(line) is int and line > 0
    })
    finding_uri = _finding_uri(uri, finding)
    result = {
        "ruleId": finding["id"],
        "level": _LEVELS.get(finding["severity"], "note"),
        "message": {"text": finding["title"].replace("{", "{{").replace("}", "}}")},
        "locations": [_location(finding_uri, lines[0] if lines else None)],
    }
    if len(lines) > 1:
        result["relatedLocations"] = [_location(finding_uri, line) for line in lines[1:]]
    return result


def write_sarif(output_path, target_path, findings, *, tool_name="Prompt Injection Auditor", source_root=None):
    """Write the report as UTF-8 JSON without replacing the scanned input."""
    output = Path(output_path)
    target = Path(target_path)
    same_path = Path(os.path.abspath(output)) == Path(os.path.abspath(target))
    if same_path or (output.exists() and target.exists() and output.samefile(target)):
        raise ValueError("The SARIF report path must differ from the scanned file.")
    report = build_sarif(target, findings, tool_name=tool_name, source_root=source_root)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
