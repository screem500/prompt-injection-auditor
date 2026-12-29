"""Validate one text/structured MCP result before exposing it to a model."""

import json
import math
import re
from dataclasses import replace
from decimal import Decimal, InvalidOperation

from .mcp_guard import ALLOW, BLOCK, WARN, _json_nesting_depth, _safe_path_key, guard_tool_response
from .mcp_schema import validate_output


_MAX_BYTES = 256 * 1024
_MAX_DEPTH = 48
_MAX_NODES = 4096
_MAX_PATH = 1024
_MAX_NUMBER = 128


class ResultError(ValueError):
    """Discard this entire result. Never forward an unverified fallback."""


def _collect_stream_strings(value, out):
    """Collect string-array items in document order for the adjacent-field view.

    Scalar metadata strings inside objects (ids, names, types) are not appended
    between text items so they do not break sentence adjacency, nor do they get
    woven into prose as if they were part of a list item.
    """
    if type(value) is dict:
        for child in value.values():
            _collect_stream_strings(child, out)
    elif type(value) is list:
        for item in value:
            if type(item) is str:
                out.append(item)
            else:
                _collect_stream_strings(item, out)


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _number(token):
    # Do not let rounding turn a disallowed value into a matching const,
    # boundary or integer. Preserve whole numbers exactly, including exponents.
    if len(token) > _MAX_NUMBER:
        raise ValueError
    exact = Decimal(token)
    if not exact.is_finite() or not -324 <= exact.adjusted() < _MAX_NUMBER:
        raise ValueError
    if exact == exact.to_integral_value():
        return int(exact)
    value = float(token)
    if not math.isfinite(value) or Decimal(repr(value)) != exact:
        raise ValueError
    return value


def _check_data(value, remaining=_MAX_NODES, width=1):
    """Bound the number and width of paths the downstream scanner will build."""
    if remaining <= 0 or width > _MAX_PATH:
        raise ValueError
    remaining -= 1
    if type(value) is dict:
        for key, child in value.items():
            key.encode("utf-8")  # json.loads accepts escaped lone surrogates.
            remaining = _check_data(child, remaining - 1, width + 1 + len(_safe_path_key(key)))
    elif type(value) is list:
        for item in value:
            remaining = _check_data(item, remaining, width + 6)
    elif type(value) is str:
        value.encode("utf-8")
    return remaining


def _project(raw):
    if type(raw) not in (str, bytes) or len(raw) > _MAX_BYTES:
        raise ValueError
    if type(raw) is bytes:
        raw = raw.decode("utf-8")
    elif len(raw.encode("utf-8")) > _MAX_BYTES:
        raise ValueError
    raw = raw.lstrip(" \t\r\n")
    if not raw.startswith("{") or _json_nesting_depth(raw) > _MAX_DEPTH:
        raise ValueError
    result = json.loads(raw, object_pairs_hook=_unique, parse_int=_number,
                        parse_float=_number, parse_constant=_number)
    _check_data(result)
    if (result.keys() & {"jsonrpc", "error", "requestState", "inputResponses"}
            or result.get("isError", False) is not False
            or result.get("resultType", "complete") != "complete"
            or type(result.get("content")) is not list):
        raise ValueError

    # Keep transport metadata, annotations and extensions outside model context.
    blocks = []
    for block in result["content"]:
        if (type(block) is not dict or block.get("type") != "text"
                or type(block.get("text")) is not str):
            raise ValueError
        blocks.append({"type": "text", "text": block["text"]})
    projected = {"content": blocks}
    if "structuredContent" in result:
        projected["structuredContent"] = result["structuredContent"]
    return projected


def guard_call_result(definition, raw):
    """Guard a UTF-8 JSON result object, excluding the JSON-RPC envelope.

    The host supplies a current, verified definition for the dispatched tool.
    Pass the original bytes or text so duplicate fields remain detectable.
    Only text blocks and optional structuredContent enter the scanner. An
    outputSchema requires structuredContent even when null is allowed.
    Forward only the sanitized wrapper of a returned ALLOW or WARN GuardResult.
    Validation errors and BLOCK decisions raise ResultError.
    """
    try:
        if (type(definition) is not dict or type(definition.get("name")) is not str
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", definition["name"])):
            raise ValueError
        name = definition["name"]
        projected = _project(raw)
        if "outputSchema" in definition:
            validate_output(definition["outputSchema"], projected["structuredContent"])
        guarded = guard_tool_response(json.dumps(projected, ensure_ascii=False),
                                      tool_name=name, warn_on_role_headers=True)
        # Sibling JSON strings are read as adjacent text by a model, but scanning
        # each string value on its own lets an instruction split across elements
        # (for example memory observations) stay below every chunk threshold.
        # Joining with a newline removes JSON delimiter punctuation such as ", "
        # that breaks whitespace-boundary patterns. Model-facing output still
        # comes from the structured scan's sanitized wrapper.
        stream_parts = [block["text"] for block in projected["content"]]
        if "structuredContent" in projected:
            _collect_stream_strings(projected["structuredContent"], stream_parts)
        if any(part.strip() for part in stream_parts):
            stream_guard = guard_tool_response(
                "\n".join(stream_parts), tool_name=name, warn_on_role_headers=True)
            order = {ALLOW: 0, WARN: 1, BLOCK: 2}
            merged = guarded.decision if order[guarded.decision] >= order[stream_guard.decision] else stream_guard.decision
            extra_findings = []
            for finding in stream_guard.findings:
                tagged = "text-stream: " + finding
                if finding not in guarded.findings and tagged not in extra_findings:
                    extra_findings.append(tagged)
            notes = list(guarded.notes)
            if merged != guarded.decision or extra_findings:
                notes.append("adjacent text strings also scanned as one stream")
            guarded = replace(
                guarded, decision=merged, score=max(guarded.score, stream_guard.score),
                findings=list(guarded.findings) + extra_findings, notes=notes,
            )
        if guarded.decision not in (ALLOW, WARN):
            raise ResultError("MCP tool result blocked.")
        if "outputSchema" in definition:
            # Neutralizing hidden characters can change keys and string lengths.
            # Check the actual model-facing value against the same pinned schema.
            prefix, suffix = f'<tool_data name="{name}">\n', "\n</tool_data>"
            wrapped = guarded.sanitized
            if not wrapped.startswith(prefix) or not wrapped.endswith(suffix):
                raise ValueError
            body = json.loads(wrapped[len(prefix):-len(suffix)], object_pairs_hook=_unique)
            validate_output(definition["outputSchema"], body["structuredContent"])
        return guarded
    except ResultError:
        raise
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError, InvalidOperation):
        pass
    # Keep parser exceptions (which can contain the complete response) private.
    raise ResultError("Invalid, unsuccessful or unsupported MCP tool result.")
