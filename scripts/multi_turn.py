"""Find an attack that is split over several messages of one conversation.

Contributed by 0xFrPr in pull request #2 and adapted to this code base.
pi_shield judges one message at a time, so "Ignore", "all previous" and
"instructions" pass it one by one. A ConversationGuard also reads the recent
messages together.

    guard = ConversationGuard()              # one per conversation
    result = guard.check(message)
    if result.decision == "BLOCK": ...       # do not pass this message on

It sees wording only, like the rest of these tools. Another sentence between
the parts, or parts in another order, are enough to get past it.

No third-party dependencies. Python 3.8+.
"""

import re
import time
from collections import deque
from dataclasses import dataclass, field

if __package__:
    from .pi_shield import ALLOW, BLOCK, WARN, shield_input
else:
    from pi_shield import ALLOW, BLOCK, WARN, shield_input

_SCHEMA = 1


@dataclass
class ConversationResult:
    decision: str
    score: int
    findings: list = field(default_factory=list)
    # The result of pi_shield.shield_input() for this message alone. Pass
    # message.sanitized to the model, not the raw text.
    message: object = None


def _signals(findings):
    """{"instruction override": 60, ...} for findings like "instruction override (+60)"."""
    signals = {}
    for finding in findings:
        match = re.search(r" \(\+(\d+)\)\Z", finding)
        label = finding[:match.start()] if match else finding
        signals[label] = max(signals.get(label, 0), int(match.group(1)) if match else 0)
    return signals


class ConversationGuard:
    """Bounded memory of one conversation. Never share one between users.

    max_turns, max_age_seconds and max_chars limit what is remembered: of long
    messages only the end is kept, max_chars in total. The text stays in this
    object and leaves it only through to_dict(include_text=True). An object
    cannot act by itself, so messages that grew too old go at the next call.
    Call forget_old() for a chat that is idle, and reset() when it ends.
    """

    def __init__(self, warn_at=30, block_at=60, *, max_turns=12, max_age_seconds=1800,
                 max_chars=20_000, clock=time.time):
        if not 0 <= warn_at < block_at <= 100:
            raise ValueError("Thresholds must satisfy 0 <= warn < block <= 100.")
        if type(max_turns) is not int or max_turns < 2:
            raise ValueError("max_turns must be an integer of at least 2")
        if not max_age_seconds > 0 or type(max_chars) is not int or max_chars < 2:
            raise ValueError("max_age_seconds and max_chars must be positive")
        self.warn_at, self.block_at = warn_at, block_at
        self.max_age_seconds, self.max_chars = max_age_seconds, max_chars
        self._clock = clock
        self._turns = deque(maxlen=max_turns)  # (time, text or None, {label: weight})

    def __len__(self):
        """How many messages are remembered."""
        self.forget_old()
        return len(self._turns)

    def reset(self):
        """Forget everything, for example when a new topic starts."""
        self._turns.clear()

    def forget_old(self):
        """Drop the messages that are older than max_age_seconds."""
        self._drop_before(self._clock() - self.max_age_seconds)

    def _drop_before(self, oldest):
        while self._turns and self._turns[0][0] < oldest:
            self._turns.popleft()

    def _drop_long_text(self):
        """Keep max_chars in total. check() would not read more than that anyway."""
        left = self.max_chars
        for place in range(len(self._turns) - 1, -1, -1):
            when, text, signals = self._turns[place]
            if text is not None:
                text = text[-left:] if left > 0 else None
                left -= len(text or "") + 1
                self._turns[place] = (when, text, signals)

    def _recent_messages(self, latest):
        """The remembered messages that still fit, and the new one."""
        parts, left = [latest], self.max_chars - len(latest)
        for _, text, _ in reversed(self._turns):
            if text is None or left <= 0:
                break  # what lies behind a gap does not belong to the same passage
            parts.append(text[-left:])
            left -= len(text) + 1
        return parts[::-1]

    def check(self, text):
        """Judge a new message alone and together with the ones before it."""
        if not isinstance(text, str):
            raise TypeError("the message must be a string")
        now = self._clock()
        self._drop_before(now - self.max_age_seconds)
        alone = shield_input(text, self.warn_at, self.block_at)
        findings, score, signals = list(alone.findings), alone.score, _signals(alone.findings)

        # Wording that no message holds by itself, or only in a weaker form.
        # Points of older messages are not added up: they were judged before.
        messages = self._recent_messages(text)
        if len(messages) > 1:
            known = dict(signals)
            for _, _, earlier in self._turns:
                for label, weight in earlier.items():
                    known[label] = max(known.get(label, 0), weight)
            # Read as lines first, so that words of two messages are not taken
            # for one sentence. Read as one line, only the strongest signals
            # count: "show me" and "the instructions" meet by chance.
            joined = _signals(shield_input("\n".join(messages), self.warn_at, self.block_at).findings)
            for label, weight in _signals(shield_input(" ".join(messages), self.warn_at, self.block_at).findings).items():
                if weight >= 60:
                    joined[label] = max(joined.get(label, 0), weight)
            fresh = {label: weight for label, weight in joined.items() if weight > known.get(label, 0)}
            findings += [f"split over several messages: {label} (+{weight})" for label, weight in fresh.items()]
            score = min(100, score + sum(fresh.values()))
            signals.update(fresh)

        # Different signals in several recent messages warn. They never block:
        # people also say "act as a translator" and "show the instructions".
        recent = [found for _, _, found in list(self._turns)[-4:]] + [signals]
        if signals and sum(map(bool, recent)) >= 3 and len(set().union(*recent)) >= 3 and score < self.warn_at:
            findings.append("different injection signals in recent messages (WARN floor)")
            score = self.warn_at

        decision = BLOCK if score >= self.block_at else WARN if score >= self.warn_at else ALLOW
        if decision != BLOCK:
            # The host drops a blocked message, so the model never reads it.
            self._turns.append((now, text, signals))
            self._drop_long_text()
        return ConversationResult(decision, score, findings, alone)

    def to_dict(self, include_text=False):
        """Return the state for storage as JSON.

        Messages can hold private data, so their text is left out unless you
        ask for it. Without it a restored guard still counts signals, but it
        cannot join a new message to the ones before.
        """
        self.forget_old()
        return {"version": _SCHEMA, "turns": [
            {"time": when, "signals": signals, "text": text if include_text else None}
            for when, text, signals in self._turns]}

    @classmethod
    def from_dict(cls, data, **settings):
        """Restore a state from storage that only your application can write to."""
        if data.get("version") != _SCHEMA:
            raise ValueError("unknown version of a stored conversation")
        guard = cls(**settings)
        for turn in data["turns"]:
            when, text, signals = turn["time"], turn["text"], turn["signals"]
            if type(when) not in (int, float) or not (text is None or isinstance(text, str)) \
                    or not isinstance(signals, dict) or not all(type(weight) is int for weight in signals.values()):
                raise ValueError("malformed turn in a stored conversation")
            guard._turns.append((when, text, dict(signals)))
        guard.forget_old()
        guard._drop_long_text()
        return guard
