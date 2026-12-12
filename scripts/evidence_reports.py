"""Reconcile the linter's ordered scanner records with its combined SARIF."""

from urllib.parse import unquote


def _field(obj, key, kind):
    # JSON true and false must never stand in for line numbers or counts.
    if not isinstance(obj, dict) or type(obj.get(key)) is not kind:
        raise ValueError(f"missing or invalid {key}")
    return obj[key]


def _location(location):
    physical = _field(location, "physicalLocation", dict)
    artifact = _field(physical, "artifactLocation", dict)
    uri = _field(artifact, "uri", str)
    path = unquote(uri, errors="strict")
    if (artifact.get("uriBaseId") != "%SRCROOT%"
            or any(part in ("", ".", "..") for part in path.split("/"))
            or any(char in path for char in ("\\", ":", "\x00"))):
        raise ValueError("expected a package-relative SARIF location")
    line = _field(_field(physical, "region", dict), "startLine", int)
    if line < 1:
        raise ValueError("invalid SARIF startLine")
    return uri, line


def _check_run(mode, record, run):
    driver = _field(_field(run, "tool", dict), "driver", dict)
    if driver.get("name") != "Agent Skills linter":
        raise ValueError("unexpected SARIF driver")
    rule_ids = [_field(rule, "id", str) for rule in _field(driver, "rules", list)]
    if any(not name.strip() for name in rule_ids) or len(set(rule_ids)) != len(rule_ids):
        raise ValueError("empty or duplicate SARIF rule ID")
    findings = _field(record, "findings", list)
    results = _field(run, "results", list)
    if len(findings) != len(results):
        raise ValueError("finding count differs from SARIF")

    exit_code = 0
    for finding, result in zip(findings, results):
        index = _field(result, "ruleIndex", int)
        if not 0 <= index < len(rule_ids) or rule_ids[index] != result.get("ruleId"):
            raise ValueError("SARIF ruleIndex disagrees with driver rules")
        level = _field(result, "level", str)
        if level not in ("error", "warning", "note"):
            raise ValueError("unexpected SARIF level")
        if level == "error":
            exit_code = 1

        locations = _field(result, "locations", list)
        if len(locations) != 1:
            raise ValueError("expected one primary SARIF location")
        uri, line = _location(locations[0])
        if mode == "single_file" and uri != "SKILL.md":
            raise ValueError("single-file finding outside SKILL.md")
        if (_field(finding, "line", int) != line or finding.get("uri") != uri
                or finding.get("ruleId") != rule_ids[index]):
            raise ValueError("scanner finding differs from SARIF rule, URI or line")

        # Grouped results preserve additional lines in increasing order.
        if "relatedLocations" in result:
            for related in _field(result, "relatedLocations", list):
                other_uri, other_line = _location(related)
                if other_uri != uri or other_line <= line:
                    raise ValueError("inconsistent SARIF relatedLocations")
                line = other_line
    if _field(record, "exit_code", int) != exit_code:
        raise ValueError("scanner exit_code disagrees with SARIF levels")
    return len(results)


def validate_reports(mode, records, report, summary, sample_ids):
    """Check report consistency in manifest order, without reading sample text."""
    if mode not in ("single_file", "package_wide"):
        raise ValueError("unknown report mode")
    if (not isinstance(sample_ids, list) or not sample_ids
            or any(not isinstance(s, str) or not s.strip() for s in sample_ids)
            or len(set(sample_ids)) != len(sample_ids)):
        raise ValueError("expected distinct manifest sample IDs")
    if _field(report, "version", str) != "2.1.0":
        raise ValueError("expected SARIF 2.1.0")
    runs = _field(report, "runs", list)
    count = len(sample_ids)
    if (not isinstance(records, list) or len(records) != count or len(runs) != count
            or _field(summary, "samples", int) != count):
        raise ValueError(f"{mode} sample counts disagree")

    # v2.9.1 runs have no sample ID. The records bind each run to a sample.
    total = 0
    for position, (sample_id, record, run) in enumerate(zip(sample_ids, records, runs), 1):
        try:
            if _field(record, "id", str) != sample_id:
                raise ValueError("sample ID differs from manifest order")
            total += _check_run(mode, record, run)
        except ValueError as error:
            raise ValueError(f"{mode} sample {position}: {error}") from error
    if _field(_field(summary, mode, dict), "total_findings", int) != total:
        raise ValueError(f"{mode} total_findings differs from SARIF")
