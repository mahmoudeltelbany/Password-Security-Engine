"""
analyzer.py

PasswordAnalyzer: combines composition checks, pattern detection,
entropy estimation, and scoring into a single analysis report.

This module never logs, prints, or persists the plaintext password
it analyzes -- callers are responsible for keeping the password out
of anything they print or write themselves.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from entropy import estimate_entropy_bits, entropy_penalty
from scoring import calculate_score
from utils import (
    has_uppercase,
    has_lowercase,
    has_digit,
    has_special,
)


@dataclass
class AnalysisResult:
    """Structured result of a password analysis. Never holds the raw password."""
    length: int
    has_uppercase: bool
    has_lowercase: bool
    has_digit: bool
    has_special: bool
    entropy_bits: float
    score: int
    classification: str
    findings: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


class PasswordAnalyzer:
    """Analyzes a password's strength without ever storing the plaintext value."""

    def analyze(self, password: str) -> AnalysisResult:
        """
        Run a full analysis of `password` and return an AnalysisResult.

        Raises:
            ValueError: if the password is empty.
        """
        if not password:
            raise ValueError("Password cannot be empty.")

        raw_entropy = estimate_entropy_bits(password)
        adjusted_entropy = entropy_penalty(password, raw_entropy)

        breakdown = calculate_score(password, adjusted_entropy)
        recommendations = self._build_recommendations(password, breakdown.findings)

        return AnalysisResult(
            length=len(password),
            has_uppercase=has_uppercase(password),
            has_lowercase=has_lowercase(password),
            has_digit=has_digit(password),
            has_special=has_special(password),
            entropy_bits=adjusted_entropy,
            score=breakdown.score,
            classification=breakdown.classification,
            findings=breakdown.findings,
            recommendations=recommendations,
        )

    @staticmethod
    def _build_recommendations(password: str, findings: List[str]) -> List[str]:
        """Derive actionable recommendations from the findings produced by scoring."""
        recommendations: List[str] = []

        if len(password) < 12:
            recommendations.append("Use at least 12-16 characters.")
        if not has_uppercase(password):
            recommendations.append("Add uppercase letters.")
        if not has_lowercase(password):
            recommendations.append("Add lowercase letters.")
        if not has_digit(password):
            recommendations.append("Add numbers.")
        if not has_special(password):
            recommendations.append("Add special characters (e.g. !, @, #, %).")

        if any(f.startswith("Repeated") for f in findings):
            recommendations.append("Avoid repeating the same character multiple times in a row.")
        if any(f.startswith("Sequential") for f in findings):
            recommendations.append("Avoid sequential patterns like 'abcd' or '1234'.")
        if any(f.startswith("Common") for f in findings):
            recommendations.append("Avoid common words or well-known password fragments.")
        if any(f.startswith("Contains a plausible year") for f in findings):
            recommendations.append("Avoid using years or dates, which are easy to guess.")

        if not recommendations:
            recommendations.append("Consider using a password manager-generated password.")

        return recommendations
