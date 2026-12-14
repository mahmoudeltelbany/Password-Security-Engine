"""
scoring.py

Documented, deterministic scoring system for password strength.

The score is a heuristic out of 100, built from weighted points
awarded for good properties and penalties subtracted for risky
properties. It is meant to give a *relative* sense of strength for
this tool's own analysis -- it is not a certified security metric
and does not guarantee resistance against real-world attacks
(e.g. targeted guessing, credential-stuffing with breached data).

Scoring breakdown (out of 100):
    +25  length >= 16
    +18  length 12-15
    +10  length 8-11
    +0   length < 8 (no points; short passwords are capped later too)
    +10  contains uppercase
    +10  contains lowercase
    +10  contains digits
    +15  contains special characters
    +20  scaled entropy bonus (entropy_bits / 4, capped at 20)
    -15  repeated character run detected
    -15  sequential pattern detected
    -20  common/predictable pattern detected
    -10  contains a plausible year (e.g. 1990-2029)

Final score is clamped to [0, 100]. Passwords shorter than 8
characters are additionally capped at 40, since short passwords are
inherently weak regardless of composition.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from utils import (
    has_uppercase,
    has_lowercase,
    has_digit,
    has_special,
    has_repeated_characters,
    has_sequential_pattern,
    contains_common_pattern,
    contains_year_pattern,
)


@dataclass
class ScoreBreakdown:
    """Holds the final score plus the findings that produced it."""
    score: int
    classification: str
    findings: List[str] = field(default_factory=list)


def classify_score(score: int) -> str:
    """Map a numeric score (0-100) to a human-readable classification."""
    if score < 20:
        return "Very Weak"
    if score < 40:
        return "Weak"
    if score < 60:
        return "Medium"
    if score < 80:
        return "Strong"
    return "Very Strong"


def calculate_score(password: str, entropy_bits: float) -> ScoreBreakdown:
    """
    Calculate a 0-100 strength score for `password`, using its
    composition and the pre-computed `entropy_bits` estimate.

    Returns a ScoreBreakdown with the score, classification, and a
    list of human-readable findings explaining what drove the score.
    """
    score = 0
    findings: List[str] = []
    length = len(password)

    # --- Length ---
    if length >= 16:
        score += 25
        findings.append("Password length is excellent (16+ characters).")
    elif length >= 12:
        score += 18
        findings.append("Password length is good (12-15 characters).")
    elif length >= 8:
        score += 10
        findings.append("Password length is acceptable (8-11 characters).")
    else:
        findings.append("Password is short (fewer than 8 characters).")

    # --- Character composition ---
    if has_uppercase(password):
        score += 10
    else:
        findings.append("No uppercase letters detected.")

    if has_lowercase(password):
        score += 10
    else:
        findings.append("No lowercase letters detected.")

    if has_digit(password):
        score += 10
    else:
        findings.append("No numbers detected.")

    if has_special(password):
        score += 15
    else:
        findings.append("No special characters detected.")

    if has_uppercase(password) and has_lowercase(password) and has_digit(password) and has_special(password):
        findings.append("Password has good character diversity.")

    # --- Entropy bonus ---
    entropy_bonus = min(entropy_bits / 4, 20)
    score += entropy_bonus

    # --- Penalties ---
    if has_repeated_characters(password):
        score -= 15
        findings.append("Repeated character sequences detected (e.g. 'aaa', '111').")

    if has_sequential_pattern(password):
        score -= 15
        findings.append("Sequential pattern detected (e.g. 'abcd', '1234', 'qwerty').")

    if contains_common_pattern(password):
        score -= 20
        findings.append("Common or easily guessable word/fragment detected.")

    if contains_year_pattern(password):
        score -= 10
        findings.append("Contains a plausible year, which is often guessable.")

    if not any(
        f.startswith(("Repeated", "Sequential", "Common"))
        for f in findings
    ):
        findings.append("No major predictable pattern detected.")

    # --- Clamp and short-password cap ---
    score = round(score)
    score = max(0, min(100, score))
    if length < 8:
        score = min(score, 40)

    classification = classify_score(score)

    return ScoreBreakdown(score=score, classification=classification, findings=findings)
