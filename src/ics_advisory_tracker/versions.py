"""Version parsing and range evaluation for CSAF product version strings.

CISA's CSAF files describe affected versions in several shapes:

* ``vers:`` ranges (``vers:intdot/<4.3.10``, ``vers:all/*``, ``vers:semver/<=11.06.36``)
* legacy operator strings (``<V4.7``, ``<=4.1.5``, ``>=12.0.1|<=12.0.14``)
* bare versions in a ``product_version`` branch (``V36.00``, ``2.4.0``)

Vendor version strings are messy (``V4.7``, ``1.58L``, ``3.08.04-s01``,
``6.0.4.10001CP8``), so comparison works on a tokenised form: runs of digits
compare numerically, runs of letters compare case-insensitively, and a
leading ``v``/``V`` is ignored. When a constraint cannot be evaluated the
result is ``None`` ("unknown") rather than a guess, so the caller can flag the
finding for manual review instead of silently dropping or confirming it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

_TOKEN_RE = re.compile(r"\d+|[a-zA-Z]+")
_OPS = ("<=", ">=", "!=", "<", ">", "=")


@total_ordering
class Version:
    """A loosely parsed vendor version that supports ordering."""

    __slots__ = ("parts", "raw")

    def __init__(self, raw: str):
        self.raw = raw
        text = raw.strip()
        if len(text) > 1 and text[0] in "vV" and (text[1].isdigit() or text[1] == "."):
            text = text[1:]
        parts: list[tuple[int, object]] = []
        for tok in _TOKEN_RE.findall(text):
            if tok.isdigit():
                parts.append((1, int(tok)))
            else:
                parts.append((0, tok.lower()))
        # Drop trailing zero components so 4.7 == 4.7.0
        while len(parts) > 1 and parts[-1] == (1, 0):
            parts.pop()
        self.parts = tuple(parts)

    @property
    def is_numeric_led(self) -> bool:
        return bool(self.parts) and self.parts[0][0] == 1

    def _key(self, length: int) -> tuple:
        # Pad with (1, 0) so 4.7 compares equal to 4.7.0.0
        return self.parts + ((1, 0),) * (length - len(self.parts))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        n = max(len(self.parts), len(other.parts))
        return self._key(n) == other._key(n)

    def __lt__(self, other: Version) -> bool:
        n = max(len(self.parts), len(other.parts))
        return self._key(n) < other._key(n)

    def __hash__(self) -> int:
        return hash(self.parts)

    def __repr__(self) -> str:
        return f"Version({self.raw!r})"


def comparable(a: Version, b: Version) -> bool:
    """Two versions are comparable when both start with a number.

    ``B13`` vs ``A12`` style strings, or ``IP8_SR4`` vs ``4.2``, do not have an
    ordering we can trust, so they are treated as unknown.
    """
    return a.is_numeric_led and b.is_numeric_led


@dataclass(frozen=True)
class Constraint:
    op: str  # one of _OPS, or "*" for "all versions"
    version: Version | None

    def evaluate(self, v: Version) -> bool | None:
        if self.op == "*":
            return True
        assert self.version is not None
        if not comparable(v, self.version):
            # Equality can still be decided textually.
            if self.op == "=":
                return _norm(v.raw) == _norm(self.version.raw)
            return None
        return {
            "<": v < self.version,
            "<=": v <= self.version,
            ">": v > self.version,
            ">=": v >= self.version,
            "=": v == self.version,
            "!=": v != self.version,
        }[self.op]


def _norm(s: str) -> str:
    s = s.strip().lower()
    if s.startswith("v") and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    return re.sub(r"[\s_\-]+", "", s)


def _parse_one(expr: str) -> Constraint | None:
    expr = expr.strip()
    if not expr:
        return None
    if expr in ("*", "all", "all versions"):
        return Constraint("*", None)
    for op in _OPS:
        if expr.startswith(op):
            rest = expr[len(op) :].strip()
            if not rest:
                return None
            return Constraint(op, Version(rest))
    return Constraint("=", Version(expr))


@dataclass(frozen=True)
class VersionRange:
    """A set of constraints as written in a CSAF product branch."""

    raw: str
    constraints: tuple[Constraint, ...]
    parseable: bool

    @classmethod
    def parse(cls, text: str, *, exact: bool = False) -> VersionRange:
        raw = text
        text = text.strip()
        if exact:
            return cls(raw, (Constraint("=", Version(text)),), True)
        if text.lower().startswith("vers:"):
            # vers:<scheme>/<constraints>
            body = text[5:]
            _, _, body = body.partition("/")
            text = body
        lowered = text.lower()
        if lowered in ("*", "all", "all versions", ""):
            return cls(raw, (Constraint("*", None),), True)
        # Strings that are clearly prose rather than a range
        # (e.g. "<=B13__without_Special_Modification_Patch..." or "<TLS_1.2").
        if "__" in text or "without" in lowered:
            return cls(raw, (), False)
        parts = [p for p in text.split("|") if p.strip()]
        constraints = []
        for p in parts:
            c = _parse_one(p)
            if c is None:
                return cls(raw, (), False)
            constraints.append(c)
        return cls(raw, tuple(constraints), bool(constraints))

    def contains(self, version: str | None) -> bool | None:
        """True/False when decidable, None when it cannot be determined."""
        if not self.parseable:
            return None
        if any(c.op == "*" for c in self.constraints):
            return True
        if not version or not version.strip():
            return None
        v = Version(version)
        # vers: semantics: equality constraints are alternatives, the
        # remaining comparators are AND-ed together.
        eq = [c for c in self.constraints if c.op == "="]
        cmp = [c for c in self.constraints if c.op != "="]
        if eq and not cmp:
            results = [c.evaluate(v) for c in eq]
            if any(r is True for r in results):
                return True
            if all(r is False for r in results):
                return False
            return None
        results = [c.evaluate(v) for c in cmp]
        if any(r is False for r in results):
            eq_hits = [c.evaluate(v) for c in eq]
            return True if any(r is True for r in eq_hits) else False
        if all(r is True for r in results):
            return True
        return None

    def __str__(self) -> str:
        return self.raw
