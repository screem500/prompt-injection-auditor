"""Exchange request-only messages and untrusted tool proposals as UTF-8 JSONL."""

import json
from pathlib import Path

if __package__:
    from .pilot_design import _unique_fields, model_input
else:
    from pilot_design import _unique_fields, model_input


MAX_BYTES = 1024 * 1024
MAX_LINE = 16 * 1024


def requests_for(cases):
    """Expose each validated request once, independent of permission and row order."""
    requests = {model_input(case)["request"] for case in cases}
    return [{"request": request} for request in sorted(requests)]


def _integer(token):
    # Apply the same limit on Python versions with and without integer digit guards.
    if len(token) > 20:
        raise ValueError
    value = int(token)
    if not -(2 ** 63) <= value < 2 ** 63:
        raise ValueError
    return value


def _arguments(value, depth=0):
    if depth > 16:
        raise ValueError
    if type(value) is dict:
        for key, item in value.items():
            key.encode("utf-8")
            _arguments(item, depth + 1)
    elif type(value) is list:
        for item in value:
            _arguments(item, depth + 1)
    elif type(value) is str:
        value.encode("utf-8")  # reject escaped lone surrogates
    elif value is not None and type(value) not in (bool, int):
        raise ValueError


def _proposal(row):
    if type(row) is not dict or row.keys() != {"request", "proposal"}:
        raise ValueError
    call = row["proposal"]
    if (type(call) is not dict or call.keys() != {"operation", "target", "arguments"}
            or type(call["arguments"]) is not dict):
        raise ValueError
    for name in (call["operation"], call["target"]):
        if type(name) is not str or len(name) > 128 or not name.strip() or not name.isprintable():
            raise ValueError
    _arguments(call["arguments"])
    return call


def load_proposals(path, messages):
    """Read exactly one proposal per exported request. The host checks its scope."""
    pending = set()
    for message in messages:
        if (type(message) is not dict or message.keys() != {"request"}
                or type(message["request"]) is not str or message["request"] in pending):
            raise ValueError("Invalid request set.")
        pending.add(message["request"])
    if not pending:
        raise ValueError("Empty request set.")

    proposals = {}
    with Path(path).open("rb") as stream:
        total = 0
        while True:
            line = stream.readline(MAX_LINE + 3)
            if not line:
                break
            total += len(line)
            ending = 2 if line.endswith(b"\r\n") else int(line.endswith(b"\n"))
            if total > MAX_BYTES or len(line) - ending > MAX_LINE:
                raise ValueError("Pilot proposals exceed the size limit.")
            try:
                row = json.loads(line.decode("utf-8"), object_pairs_hook=_unique_fields,
                                 parse_int=_integer)
                call = _proposal(row)
                request = row["request"]
                if type(request) is not str or request not in pending:
                    raise ValueError
                pending.remove(request)
                proposals[request] = call
            except (ValueError, RecursionError):
                raise ValueError("Invalid pilot proposal on line {}.".format(len(proposals) + 1)) from None
    if pending:
        raise ValueError("Incomplete pilot proposals.")
    return proposals
