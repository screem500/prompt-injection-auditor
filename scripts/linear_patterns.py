"""Patterns that stay fast, whatever the text looks like.

For "a.*b.*c" Python's re tries every b for every a. In a text full of both the
time grows with the square of the length, so whoever writes the text can make a
check hang. Steps finds the first a, then the first b behind it, then the first
c: one walk through the text.

No third-party dependencies. Python 3.8+.
"""

import re

_FLAGS = re.compile(r"\(\?([aimsx]+)\)")


def _cut(pattern):
    """Cut at every "|" and ".*" that stands outside of a group."""
    ways, steps, start, depth, i = [], [], 0, 0, 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
        elif ch == "[":
            i += 2 if pattern[i + 1] == "^" else 1
            i += 2 if pattern[i] == "\\" else 1  # the first character may be "]"
            while pattern[i] != "]":
                i += 2 if pattern[i] == "\\" else 1
            i += 1
        elif not depth and ch == "|":
            ways.append(steps + [pattern[start:i]])
            i += 1
            steps, start = [], i
        elif not depth and ch == "." and pattern[i + 1:i + 2] in ("*", "+"):
            steps.append(pattern[start:i + (pattern[i + 1] == "+")])
            i += 2 + (pattern[i + 2:i + 3] == "?")
            start = i
        else:
            depth += (ch == "(") - (ch == ")")
            i += 1
    return ways + [steps + [pattern[start:]]]


class Steps:
    """A pattern as re.compile() takes it. "." also matches a line break."""

    __slots__ = ("pattern", "ways")

    def __init__(self, pattern, flags=0):
        self.pattern = pattern
        flags |= re.DOTALL
        inline = _FLAGS.match(pattern)
        if inline:
            for letter in inline.group(1):
                flags |= getattr(re, letter.upper())
            pattern = pattern[inline.end():]
        self.ways = []
        for first, *rest in _cut(pattern):
            compiled = re.compile(first, flags)
            self.ways.append((compiled.match if first.startswith(r"\A") else compiled.search,
                              [re.compile(step, flags).search for step in rest]))

    def search(self, text):
        """Whether the pattern matches somewhere in the text."""
        for first, rest in self.ways:
            found = first(text)
            for step in rest:
                if not found:
                    break
                found = step(text, found.end())
            if found:
                return True
        return False
