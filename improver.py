"""
improver.py

PasswordImprover: identifies weaknesses in an existing password and
recommends a genuinely stronger alternative. It never simply appends
characters (e.g. "123" or "!") to the original password, since that
pattern is itself predictable and well known to attackers.

The original password is never stored, logged, or included in any
report -- only the caller-visible AnalysisResult and a freshly
generated replacement password are returned.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from analyzer import AnalysisResult, PasswordAnalyzer
from generator import GeneratorOptions, PasswordGenerator


@dataclass
class ImprovementResult:
    """Result of analyzing and improving a password. Holds no original password."""
    analysis: AnalysisResult
    weaknesses: List[str]
    suggested_password: str


class PasswordImprover:
    """Analyzes a password's weaknesses and proposes a stronger replacement."""

    def __init__(self) -> None:
        self._analyzer = PasswordAnalyzer()
        self._generator = PasswordGenerator()

    def improve(self, password: str, target_length: int = 16) -> ImprovementResult:
        """
        Analyze `password` and produce a completely new, stronger
        replacement rather than modifying the original.

        Raises:
            ValueError: if the password is empty.
        """
        if not password:
            raise ValueError("Password cannot be empty.")

        analysis = self._analyzer.analyze(password)
        weaknesses = self._identify_weaknesses(analysis)

        # Always generate a brand-new password rather than mutating
        # the original -- this avoids the predictable "append a digit
        # or symbol" anti-pattern.
        length = max(target_length, analysis.length, 12)
        options = GeneratorOptions(
            length=length,
            use_uppercase=True,
            use_lowercase=True,
            use_digits=True,
            use_special=True,
        )
        suggested_password = self._generator.generate(options)

        return ImprovementResult(
            analysis=analysis,
            weaknesses=weaknesses,
            suggested_password=suggested_password,
        )

    @staticmethod
    def _identify_weaknesses(analysis: AnalysisResult) -> List[str]:
        """Translate an AnalysisResult's findings into a plain weaknesses list."""
        weaknesses: List[str] = []

        if analysis.length < 12:
            weaknesses.append("Password is too short for reliable security.")
        if not analysis.has_uppercase:
            weaknesses.append("Missing uppercase letters.")
        if not analysis.has_lowercase:
            weaknesses.append("Missing lowercase letters.")
        if not analysis.has_digit:
            weaknesses.append("Missing numbers.")
        if not analysis.has_special:
            weaknesses.append("Missing special characters.")

        for finding in analysis.findings:
            if finding.startswith(("Repeated", "Sequential", "Common", "Contains a plausible year")):
                weaknesses.append(finding)

        if not weaknesses:
            weaknesses.append("No major weaknesses detected, but a longer, randomly generated password is still recommended.")

        return weaknesses
