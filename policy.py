"""
policy.py

PasswordPolicy: a configurable set of password requirements
(minimum length, required character categories) and a checker that
tests a password against that policy without storing the password.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from utils import has_uppercase, has_lowercase, has_digit, has_special


@dataclass
class PasswordPolicy:
    """A configurable password policy."""
    minimum_length: int = 8
    require_uppercase: bool = True
    require_lowercase: bool = True
    require_digits: bool = True
    require_special: bool = True


@dataclass
class PolicyCheckResult:
    """Result of checking a password against a PasswordPolicy."""
    passed: bool
    checks: List[tuple] = field(default_factory=list)  # (label, passed: bool)
    recommendations: List[str] = field(default_factory=list)


class PasswordPolicyChecker:
    """Checks passwords against a PasswordPolicy."""

    def check(self, password: str, policy: PasswordPolicy) -> PolicyCheckResult:
        """
        Check `password` against `policy` and return a PolicyCheckResult.

        Raises:
            ValueError: if the password is empty.
        """
        if not password:
            raise ValueError("Password cannot be empty.")

        checks: List[tuple] = []
        recommendations: List[str] = []

        length_ok = len(password) >= policy.minimum_length
        checks.append(("Minimum Length", length_ok))
        if not length_ok:
            recommendations.append(f"Use at least {policy.minimum_length} characters.")

        if policy.require_uppercase:
            ok = has_uppercase(password)
            checks.append(("Uppercase", ok))
            if not ok:
                recommendations.append("Add at least one uppercase letter.")

        if policy.require_lowercase:
            ok = has_lowercase(password)
            checks.append(("Lowercase", ok))
            if not ok:
                recommendations.append("Add at least one lowercase letter.")

        if policy.require_digits:
            ok = has_digit(password)
            checks.append(("Numbers", ok))
            if not ok:
                recommendations.append("Add at least one number.")

        if policy.require_special:
            ok = has_special(password)
            checks.append(("Special Characters", ok))
            if not ok:
                recommendations.append("Add at least one special character.")

        passed = all(result for _, result in checks)

        return PolicyCheckResult(passed=passed, checks=checks, recommendations=recommendations)
