"""
utils.py

Shared utility functions for the Password Security Engine:
input validation, pattern detection helpers, and small reusable
building blocks used across the other modules.
"""

from __future__ import annotations

import re
import string
from pathlib import Path
from typing import List

# A short list of very common passwords / fragments used for
# basic "predictable pattern" detection. This is intentionally
# small and fast rather than exhaustive (a full breach-corpus
# check is out of scope for a local, offline tool).
COMMON_PATTERNS: List[str] = [
    "password", "letmein", "qwerty", "admin", "welcome",
    "iloveyou", "monkey", "dragon", "football", "master",
    "abc123", "123456", "111111", "000000", "trustno1",
    "login", "princess", "sunshine", "shadow", "superman",
]

# Sequential runs commonly typed on a keyboard or in order.
SEQUENTIAL_RUNS: List[str] = [
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]

SPECIAL_CHARACTERS: str = string.punctuation


def has_uppercase(password: str) -> bool:
    """Return True if the password contains at least one uppercase letter."""
    return any(char.isupper() for char in password)


def has_lowercase(password: str) -> bool:
    """Return True if the password contains at least one lowercase letter."""
    return any(char.islower() for char in password)


def has_digit(password: str) -> bool:
    """Return True if the password contains at least one digit."""
    return any(char.isdigit() for char in password)


def has_special(password: str) -> bool:
    """Return True if the password contains at least one special character."""
    return any(char in SPECIAL_CHARACTERS for char in password)


def character_pool_size(password: str) -> int:
    """
    Estimate the size of the character pool the password was likely
    drawn from, based on which character categories are present.
    Used for entropy estimation.
    """
    pool = 0
    if has_lowercase(password):
        pool += 26
    if has_uppercase(password):
        pool += 26
    if has_digit(password):
        pool += 10
    if has_special(password):
        pool += len(SPECIAL_CHARACTERS)
    return pool or 1  # avoid a zero pool for an empty/odd password


def has_repeated_characters(password: str, threshold: int = 3) -> bool:
    """
    Detect runs of the same character repeated `threshold` or more
    times in a row, e.g. 'aaa' or '111'.
    """
    if len(password) < threshold:
        return False
    count = 1
    for i in range(1, len(password)):
        if password[i] == password[i - 1]:
            count += 1
            if count >= threshold:
                return True
        else:
            count = 1
    return False


def has_sequential_pattern(password: str, run_length: int = 4) -> bool:
    """
    Detect ascending or descending sequential runs (e.g. 'abcd',
    '4321') and common keyboard-row runs (e.g. 'qwerty') of at
    least `run_length` characters.
    """
    lowered = password.lower()

    # Keyboard-row / alphabet / digit sequences and their reverses.
    for run in SEQUENTIAL_RUNS:
        for i in range(len(run) - run_length + 1):
            window = run[i:i + run_length]
            if window in lowered or window[::-1] in lowered:
                return True

    # Generic ascending/descending numeric or alphabetic sequences
    # not already covered by SEQUENTIAL_RUNS (e.g. offsets within
    # a longer password).
    for i in range(len(lowered) - run_length + 1):
        window = lowered[i:i + run_length]
        if _is_ascending_or_descending(window):
            return True

    return False


def _is_ascending_or_descending(window: str) -> bool:
    """Return True if all characters in `window` form a strict run of
    consecutive ascending or descending code points."""
    if len(window) < 2:
        return False
    codes = [ord(c) for c in window]
    ascending = all(b - a == 1 for a, b in zip(codes, codes[1:]))
    descending = all(a - b == 1 for a, b in zip(codes, codes[1:]))
    return ascending or descending


def contains_common_pattern(password: str) -> bool:
    """Return True if a known common password fragment appears in the password."""
    lowered = password.lower()
    return any(pattern in lowered for pattern in COMMON_PATTERNS)


def contains_year_pattern(password: str) -> bool:
    """Return True if the password contains a plausible 4-digit year (1900-2099)."""
    return bool(re.search(r"(19|20)\d{2}", password))


def validate_directory_path(raw_path: str) -> Path:
    """
    Validate and normalize a user-supplied directory path.

    Raises:
        ValueError: if the path is empty, points to an existing
            file (not a directory), or cannot be created.
    """
    if not raw_path or not raw_path.strip():
        raise ValueError("Path cannot be empty.")

    path = Path(raw_path.strip()).expanduser()

    if path.exists() and not path.is_dir():
        raise ValueError(f"'{path}' exists and is not a directory.")

    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError(f"Could not create directory '{path}': {exc}") from exc

    return path


def prompt_yes_no(prompt: str) -> bool:
    """Prompt the user for a Y/N answer. Re-prompts on invalid input."""
    while True:
        answer = input(prompt).strip().lower()
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("Please enter Y or N.")


def prompt_int(prompt: str, minimum: int = 1, maximum: int = 128) -> int:
    """Prompt the user for an integer within [minimum, maximum]. Re-prompts on invalid input."""
    while True:
        raw = input(prompt).strip()
        try:
            value = int(raw)
        except ValueError:
            print("Please enter a whole number.")
            continue
        if value < minimum or value > maximum:
            print(f"Please enter a number between {minimum} and {maximum}.")
            continue
        return value
