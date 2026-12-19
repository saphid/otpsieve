"""Offline synthetic verification harness for otpsieve.

Everything here is synthetic: invented senders, invented codes, invented mail text. No real
mailbox content may ever be added. Run it with::

    PYTHONPATH=src python -m verify [--seed N] [--json] [--quick]

Layers:
- ``codes``       seeded code generators per shape (numeric, spaced, prefixed, alphanumeric, letters).
- ``corpus``      labelled positive and hard-negative cases built from templates x shapes x renderings.
- ``render``      block renderings (plain, flattened, glued, HTML) plus noise and whitespace perturbations.
- ``metamorphic`` property checks with counterexample minimisation.
- ``runner``      metrics, ratchet against ``known_failures.json``, PASS/FAIL.
"""
from __future__ import annotations

DEFAULT_SEED = 20261218
