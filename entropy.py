"""
entropy.py

Approximate password entropy estimation.

This is a simplified, pool-based estimate (Shannon-style), not a
guarantee of real-world crack resistance. Real-world resistance also
depends on whether the password (or parts of it) appears in breach
corpora, which this offline tool does not check against.
"""

from __future__ import annotations

import math

from utils import character_pool_size


def estimate_entropy_bits(password: str) -> float:
    """
    Estimate password entropy in bits using the classic formula:

        entropy = length * log2(pool_size)

    where `pool_size` is the size of the character set the password
    appears to draw from (lowercase, uppercase, digits, symbols).

    This treats each character as independently and uniformly drawn
    from the pool, which overestimates entropy for predictable or
    patterned passwords -- callers should combine this with pattern
    detection (see analyzer.py) rather than relying on entropy alone.
    """
    if not password:
        return 0.0

    pool_size = character_pool_size(password)
    bits = len(password) * math.log2(pool_size)
    return round(bits, 2)


def entropy_penalty(password: str, base_bits: float) -> float:
    """
    Apply a heuristic penalty to the raw entropy estimate when the
    password shows repetition, since repeated characters reduce the
    *effective* randomness even though the naive pool-based formula
    does not account for it.

    Returns the adjusted entropy in bits (never below 0).
    """
    if not password:
        return 0.0

    unique_chars = len(set(password))
    total_chars = len(password)

    # Ratio of unique characters to total length; a low ratio means
    # heavy repetition, which we penalize proportionally.
    uniqueness_ratio = unique_chars / total_chars
    adjusted = base_bits * uniqueness_ratio

    return round(max(adjusted, 0.0), 2)
