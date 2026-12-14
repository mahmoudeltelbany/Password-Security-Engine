"""
generator.py

PasswordGenerator: generates cryptographically strong random
passwords using Python's `secrets` module (never `random`, which
is not suitable for security-sensitive purposes).
"""

from __future__ import annotations

import string
from dataclasses import dataclass
from secrets import choice as secrets_choice

from utils import SPECIAL_CHARACTERS


@dataclass
class GeneratorOptions:
    """Configuration for a single password-generation request."""
    length: int = 16
    use_uppercase: bool = True
    use_lowercase: bool = True
    use_digits: bool = True
    use_special: bool = True


class PasswordGenerator:
    """Generates secure random passwords that satisfy the requested composition."""

    def generate(self, options: GeneratorOptions) -> str:
        """
        Generate a password matching `options`.

        Guarantees at least one character from each selected category
        is present, then fills the remainder from the combined pool,
        and finally shuffles so required characters aren't always in
        the same positions.

        Raises:
            ValueError: if no character categories are selected, or
                the requested length is too short to include one of
                each selected category.
        """
        categories = self._active_categories(options)
        if not categories:
            raise ValueError("At least one character category must be selected.")

        if options.length < len(categories):
            raise ValueError(
                f"Length must be at least {len(categories)} to include every selected category."
            )

        # Guarantee at least one character from each selected category.
        password_chars = [secrets_choice(pool) for pool in categories]

        # Fill the rest of the length from the combined pool.
        combined_pool = "".join(categories)
        remaining = options.length - len(password_chars)
        password_chars.extend(secrets_choice(combined_pool) for _ in range(remaining))

        # Shuffle using secrets-backed randomness (Fisher-Yates).
        self._secure_shuffle(password_chars)

        return "".join(password_chars)

    @staticmethod
    def _active_categories(options: GeneratorOptions) -> list:
        """Return the list of character pools selected in `options`."""
        categories = []
        if options.use_uppercase:
            categories.append(string.ascii_uppercase)
        if options.use_lowercase:
            categories.append(string.ascii_lowercase)
        if options.use_digits:
            categories.append(string.digits)
        if options.use_special:
            categories.append(SPECIAL_CHARACTERS)
        return categories

    @staticmethod
    def _secure_shuffle(chars: list) -> None:
        """In-place Fisher-Yates shuffle using `secrets` for the random index."""
        for i in range(len(chars) - 1, 0, -1):
            j = secrets_choice(range(i + 1))
            chars[i], chars[j] = chars[j], chars[i]
