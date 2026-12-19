"""Seeded synthetic code generators, one per code shape.

``gen`` draws an ordinary code of the shape. ``uniform`` draws any code of the same shape, including
values that happen to look like something else (a 4-digit code inside the year range, say), and is
what the code-substitution property uses. ``norm`` is the oracle normalisation: what a caller would
type into the form.
"""
from __future__ import annotations

import random
import re
from collections.abc import Callable
from dataclasses import dataclass

_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_LOWER = _UPPER.lower()
_DIGITS = "0123456789"
# Consonant-heavy alphabets keep letter-only codes from spelling real words by accident.
_CONS_LOWER = "bcdfghjkmnpqrtvwxz"
_CONS_UPPER = _CONS_LOWER.upper()
_VOWELS = "aeiou"


def _digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(_DIGITS) for _ in range(n))


def _ordinary_digits(rng: random.Random, n: int) -> str:
    """Digits with no accidental second meaning: not a 1990-2099 year, not one repeated digit."""
    while True:
        out = _digits(rng, n)
        if n == 4 and 1990 <= int(out) <= 2099:
            continue
        if len(set(out)) < 2:
            continue
        return out


def _alnum(rng: random.Random, n: int, alphabet: str, *, need: tuple[str, ...]) -> str:
    """Random string over ``alphabet`` containing at least one character from each ``need`` class."""
    while True:
        out = "".join(rng.choice(alphabet) for _ in range(n))
        if all(any(ch in cls for ch in out) for cls in need):
            return out


def _camel_letters(rng: random.Random, n: int) -> str:
    """Letter-only code with an interior capital and a lowercase letter (Notion style)."""
    while True:
        out = "".join(rng.choice(_CONS_LOWER + _CONS_UPPER) for _ in range(n))
        if any(ch.isupper() for ch in out[1:]) and any(ch.islower() for ch in out):
            return out


def _pseudo_word(rng: random.Random) -> str:
    n = rng.randint(3, 5)
    return "".join(rng.choice(_VOWELS if i % 2 else _CONS_LOWER) for i in range(n))


def _words(rng: random.Random) -> str:
    return "-".join(_pseudo_word(rng) for _ in range(4))


def _strip_seps(raw: str) -> str:
    return re.sub(r"[- ]", "", raw)


def _identity(raw: str) -> str:
    return raw


def _after_prefix(raw: str) -> str:
    return raw.split("-", 1)[1]


@dataclass(frozen=True)
class Shape:
    name: str
    kind: str | None
    gen: Callable[[random.Random], str]
    norm: Callable[[str], str] = _identity
    uniform: Callable[[random.Random], str] | None = None
    numeric: bool = False
    # Named same-shape draws with a property that has tripped extractors before (leading zero,
    # a digits-only first group, ...). The substitution property tries each of them every run.
    specials: tuple[tuple[str, Callable[[random.Random], str]], ...] = ()

    def draw(self, rng: random.Random, *, uniform: bool = False) -> str:
        if uniform and self.uniform is not None:
            return self.uniform(rng)
        return self.gen(rng)


def _letters(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(_CONS_UPPER) for _ in range(n))


def _nonzero_digits(rng: random.Random, n: int) -> str:
    return rng.choice("123456789") + _digits(rng, n - 1)


def _num(n: int) -> Shape:
    specials: list[tuple[str, Callable[[random.Random], str]]] = [
        ("leading_zero", lambda rng: "0" + _ordinary_digits(rng, n - 1) if n > 4 else "0" + _digits(rng, 3)),
        ("repeated_digit", lambda rng: rng.choice("123456789") * n),
    ]
    if n == 4:
        specials.append(("year_like", lambda rng: str(rng.randint(1990, 2099))))
    return Shape(
        f"num{n}",
        "numeric" if n <= 8 else None,
        lambda rng: _ordinary_digits(rng, n),
        uniform=lambda rng: _digits(rng, n),
        numeric=True,
        specials=tuple(specials),
    )


def _grouped(name: str, groups: tuple[int, ...], sep: str) -> Shape:
    def gen(rng: random.Random) -> str:
        digits = _ordinary_digits(rng, sum(groups))
        parts, pos = [], 0
        for g in groups:
            parts.append(digits[pos:pos + g])
            pos += g
        return sep.join(parts)

    def leading_zero(rng: random.Random) -> str:
        return "0" + gen(rng)[1:]

    return Shape(name, "spaced_numeric", gen, norm=_strip_seps, numeric=True,
                 specials=(("leading_zero", leading_zero),))


def _prefixed(name: str, prefix: str, n: int) -> Shape:
    return Shape(name, "prefixed", lambda rng: f"{prefix}-{_ordinary_digits(rng, n)}", norm=_after_prefix, numeric=True)


def _upper_alnum(n: int) -> Shape:
    half = n // 2
    return Shape(
        f"upalnum{n}",
        "alphanumeric",
        lambda rng: _alnum(rng, n, _UPPER + _DIGITS, need=(_UPPER, _DIGITS)),
        specials=(
            ("digits_then_letters", lambda rng: _nonzero_digits(rng, half) + _letters(rng, n - half)),
            ("letters_then_digits", lambda rng: _letters(rng, n - half) + _digits(rng, half)),
            ("single_letter_last", lambda rng: _nonzero_digits(rng, n - 1) + _letters(rng, 1)),
        ),
    )


def _upper_alnum_hyphen(name: str, left: int, right: int) -> Shape:
    def gen(rng: random.Random) -> str:
        # An ordinary draw has a letter in each group; digit-only groups are the directed specials.
        while True:
            body = _alnum(rng, left + right, _UPPER + _DIGITS, need=(_UPPER, _DIGITS))
            if not body[:left].isdigit() and not body[left:].isdigit():
                return f"{body[:left]}-{body[left:]}"

    return Shape(
        name, "alphanumeric", gen, norm=_strip_seps,
        specials=(
            ("digits_then_letters", lambda rng: f"{_nonzero_digits(rng, left)}-{_letters(rng, right)}"),
            ("letters_then_digits", lambda rng: f"{_letters(rng, left)}-{_digits(rng, right)}"),
        ),
    )


def _upper_letters_hyphen(name: str, left: int, right: int) -> Shape:
    def gen(rng: random.Random) -> str:
        body = "".join(rng.choice(_CONS_UPPER) for _ in range(left + right))
        return f"{body[:left]}-{body[left:]}"

    return Shape(name, None, gen, norm=_strip_seps)


def _mixed_alnum(n: int) -> Shape:
    return Shape(
        f"mixed{n}",
        "alphanumeric_mixed",
        lambda rng: _alnum(rng, n, _UPPER + _LOWER + _DIGITS, need=(_UPPER, _LOWER, _DIGITS)),
        specials=(
            # Reads like digits glued to a capitalised word, which the flattened-HTML pass looks for.
            ("digits_then_capitalised",
             lambda rng: _nonzero_digits(rng, n - 2) + rng.choice(_CONS_UPPER) + rng.choice(_CONS_LOWER)),
            ("letters_then_digits",
             lambda rng: rng.choice(_CONS_UPPER) + rng.choice(_CONS_LOWER) + _digits(rng, n - 2)),
        ),
    )


def _lower_alnum(n: int) -> Shape:
    return Shape(
        f"lower{n}",
        "alphanumeric_mixed",
        lambda rng: _alnum(rng, n, _LOWER + _DIGITS, need=(_LOWER, _DIGITS)),
    )


SHAPES: dict[str, Shape] = {
    s.name: s
    for s in (
        _num(4), _num(5), _num(6), _num(7), _num(8), _num(9), _num(10),
        _grouped("sp33", (3, 3), " "),
        _grouped("hy33", (3, 3), "-"),
        _grouped("sp44", (4, 4), " "),
        _grouped("hy44", (4, 4), "-"),
        _grouped("sp222", (2, 2, 2), " "),
        _grouped("sp1x6", (1, 1, 1, 1, 1, 1), " "),
        _prefixed("gpre", "G", 6),
        _prefixed("fbpre", "FB", 5),
        _upper_alnum(6), _upper_alnum(8), _upper_alnum(10),
        _upper_alnum_hyphen("upalnum_hy44", 4, 4),
        _upper_alnum_hyphen("upalnum_hy33", 3, 3),
        _upper_letters_hyphen("upletters_hy33", 3, 3),
        _mixed_alnum(6), _mixed_alnum(8), _mixed_alnum(10),
        _lower_alnum(6), _lower_alnum(10),
        Shape(
            "steam5",
            "alphanumeric_short",
            lambda rng: _alnum(rng, 5, _UPPER + _DIGITS, need=(_UPPER, _DIGITS)),
        ),
        # Steam Guard codes are drawn from letters and digits, so some are all letters by chance.
        Shape("steam5_letters", None, lambda rng: "".join(rng.choice(_CONS_UPPER) for _ in range(5))),
        Shape("letters_lower8", "letters", lambda rng: "".join(rng.choice(_CONS_LOWER) for _ in range(8))),
        Shape("letters_lower6", "letters", lambda rng: "".join(rng.choice(_CONS_LOWER) for _ in range(6))),
        Shape("letters_upper7", "letters", lambda rng: "".join(rng.choice(_CONS_UPPER) for _ in range(7))),
        Shape("letters_camel6", "letters", lambda rng: _camel_letters(rng, 6)),
        Shape("words4", "letters", _words),
    )
}

