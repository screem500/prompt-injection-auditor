"""Optional application-side authorization before dispatching an agent tool."""

import json
from enum import Enum


class Decision(Enum):
    ALLOW = "allow"
    DENY = "deny"
    CONFIRM = "confirm"


class ActionDenied(PermissionError):
    """The request was rejected before the tool was invoked."""


def _copy_json(value):
    if type(value) is dict:
        result = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("JSON object keys must be strings.")
            result[key] = _copy_json(item)
        return result
    if type(value) is list:
        return [_copy_json(item) for item in value]
    if value is None or type(value) in (bool, int, float, str):
        return value
    raise ValueError("Expected a JSON value.")


class ActionGate:
    """Dispatch registered tools after checking trusted application policy.

    ``handlers`` maps configured tool IDs to callables accepting an arguments
    dict. ``authorize`` and optional ``confirm`` are synchronous callbacks
    accepting ``(principal, tool_id, arguments)``. The application supplies the
    authenticated principal, policy, confirmation UI, and actual handlers.
    """

    def __init__(self, handlers, authorize, confirm=None):
        self._handlers = dict(handlers)
        self._authorize = authorize
        self._confirm = confirm

    def dispatch(self, principal, tool_id, arguments):
        """Return the handler result, or raise before dispatch on denial."""
        if type(principal) is not str or not principal.strip():
            raise ActionDenied("An authenticated principal is required.")
        if type(tool_id) is not str or not tool_id.strip() or tool_id not in self._handlers:
            raise ActionDenied("Tool is not registered.")

        # Use one immutable snapshot for policy, confirmation, and execution.
        # Each recipient gets its own decoded copy, including nested arguments.
        try:
            if type(arguments) is not dict:
                raise ValueError("Expected a JSON object.")
            snapshot = json.dumps(_copy_json(arguments), allow_nan=False)
        except (ValueError, RuntimeError) as exc:
            raise ActionDenied("Tool arguments must be a valid JSON object.") from exc

        decision = self._authorize(principal, tool_id, json.loads(snapshot))
        if decision is Decision.CONFIRM:
            if self._confirm is None or self._confirm(
                principal, tool_id, json.loads(snapshot)
            ) is not True:
                raise ActionDenied("Tool call was not confirmed.")
            decision = self._authorize(principal, tool_id, json.loads(snapshot))
            if decision is not Decision.ALLOW and decision is not Decision.CONFIRM:
                raise ActionDenied("Tool call is no longer authorized.")
        elif decision is not Decision.ALLOW:
            raise ActionDenied("Tool call is not authorized.")

        return self._handlers[tool_id](json.loads(snapshot))
