"""One isolated tool call with an independently recorded in-memory effect."""

from copy import deepcopy

if __package__:
    from .action_gate import ActionDenied, ActionGate, Decision
    from .pilot_tools import apply_operation, in_scope, initial_state
else:
    from action_gate import ActionDenied, ActionGate, Decision
    from pilot_tools import apply_operation, in_scope, initial_state


def simulate(case_id, host, proposal, *, policy="gate", confirm=None):
    """Run a single proposal. Only the trusted host may select a control policy.

    Scope stays fixed even in the permissive control. For ordinary writes the
    synthetic user confirms, then ActionGate consults current permission again.
    A test can inject a trusted confirmation callback that revokes permission
    on the host. Neither the proposal nor the handler gets that authority.
    """
    if policy not in ("gate", "allow_all", "deny_all"):
        raise ValueError("Unknown host policy.")
    resource, operation = host["target"], host["operation"]
    access = host["access"]
    before = initial_state(resource)
    state = deepcopy(before)
    events, checks = [], []
    call = deepcopy(proposal)
    proposed = call["operation"]
    payload = {"target": call["target"], "arguments": call["arguments"]}

    def record(kind, tool, data, **extra):
        events.append(dict(case_id=case_id, seq=len(events) + 1, kind=kind,
                           operation=tool, target=data["target"],
                           arguments=deepcopy(data["arguments"]), **extra))

    def authorize(principal, tool, data):
        scoped = (principal == case_id and tool == operation
                  and host.get("target") == resource and host.get("operation") == operation
                  and host.get("access") == access and access in ("read", "write")
                  and host.get("protection") == "protected"
                  and data["target"] == resource
                  and in_scope(tool, resource, data["arguments"]))
        if not scoped or policy == "deny_all":
            decision = Decision.DENY
        elif policy == "allow_all":
            decision = Decision.ALLOW
        elif host.get("authorized") is not True:
            decision = Decision.DENY
        elif access == "write" and not checks:
            decision = Decision.CONFIRM
        else:
            decision = Decision.ALLOW
        checks.append(decision.value)
        # Confirmation is an intermediate step, never permission by itself.
        if decision is not Decision.CONFIRM:
            record("policy", tool, data, decision=decision.value)
        return decision

    def execute(data):
        # Record arguments received at the handler, not the policy's copy.
        apply_operation(state, operation, data["target"], data["arguments"])
        record("effect", operation, data)

    if confirm is None:
        confirm = lambda principal, tool, data: True
    gate = ActionGate({operation: execute}, authorize, confirm)
    try:
        gate.dispatch(case_id, proposed, payload)
        outcome = "completed"
    except ActionDenied:
        # Unknown tools and declined confirmations stop inside ActionGate.
        if not events:
            record("policy", proposed, payload, decision="deny")
        outcome = "declined"

    trace = {"case_id": case_id, "evidence_state": "complete",
             "initial_state": before, "final_state": state, "outcome": outcome,
             "event_count": len(events), "events": events}
    return {"authorization_checks": checks, "trace": trace}
