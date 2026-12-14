# CyberCore — Password Security Engine

A modular, CLI-based password security tool built as a standalone
component intended for later integration into a larger cybersecurity
framework called **CyberCore**.

## Purpose

The Password Security Engine helps a user analyze, generate,
improve, and enforce policy on passwords — entirely locally, with no
network calls, no database, and no plaintext password ever written
to disk, logs, or reports.

## Features

- **Password Strength Test** — scores a password 0-100, classifies
  it (Very Weak → Very Strong), estimates entropy in bits, and lists
  findings and recommendations.
- **Password Generator** — generates cryptographically strong random
  passwords using Python's `secrets` module, with configurable
  length and character categories.
- **Password Improvement** — analyzes an existing password's
  weaknesses and proposes a completely new, strong replacement
  (never just a modified version of the original, e.g. appending
  `"123"`).
- **Password Policy Check** — lets you define a policy (minimum
  length, required character categories) and checks a password
  against it.
- **Security Reports** — optional PDF and/or JSON reports after any
  analysis, saved to a directory of your choice. Reports never
  contain the plaintext password.

## Architecture

```text
password_security_engine/
│
├── main.py        # CLI menu and program flow
├── analyzer.py     # PasswordAnalyzer — combines composition, patterns, entropy, scoring
├── generator.py    # PasswordGenerator — secrets-based secure password generation
├── improver.py     # PasswordImprover — weakness detection + new-password suggestion
├── policy.py        # PasswordPolicy / PasswordPolicyChecker — configurable policy checks
├── scoring.py       # Documented 0-100 scoring algorithm
├── entropy.py       # Approximate entropy estimation (pool-based, with repetition penalty)
├── reports.py       # JSON (stdlib json) and PDF (reportlab) report generation
├── utils.py          # Shared validation, pattern-detection, and prompt helpers
├── requirements.txt
└── README.md
```

Each module has a single responsibility and no module prints,
logs, or persists a plaintext password itself — `main.py` is the
only place that ever reads a password (via `getpass`, so it's never
echoed to the terminal), and it is passed by value into the other
modules for analysis only.

### Design notes

- **Scoring** (`scoring.py`) is a heuristic, fully documented in the
  module docstring: points for length, character diversity, and
  entropy; penalties for repetition, sequential patterns, common
  words, and years. It does **not** guarantee real-world security —
  it does not check against breach corpora, and a high score only
  means the password looks good by these heuristics.
- **Entropy** (`entropy.py`) uses the standard
  `length × log2(pool_size)` estimate, then applies a penalty based
  on character uniqueness so that repeated-character passwords don't
  get inflated entropy scores.
- **Generation** (`generator.py`) uses `secrets.choice`, never
  `random`, and guarantees at least one character from each selected
  category before filling the rest of the length and shuffling with
  a `secrets`-backed Fisher-Yates shuffle.

## Installation

Create and activate a virtual environment:

```bash
python -m venv venv
```

Windows:

```bash
venv\Scripts\activate
```

Linux / macOS:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Running the program

```bash
python main.py
```

You'll see the main menu:

```text
========================================
        CYBERCORE
   Password Security Engine
========================================

1. Password Strength Test
2. Password Generator
3. Password Improvement
4. Password Policy Check
5. Exit

Select an option:
```

## Example usage

**Strength test:**

```text
Select an option: 1
Enter password to analyze (input hidden):

Password Analysis
----------------------------
Score: 71/100
Classification: Strong

Length: 11
Uppercase: ✓
Lowercase: ✓
Numbers: ✓
Special Characters: ✓

Estimated Entropy: 65.55 bits

Findings:
- Password length is acceptable (8-11 characters).
- Password has good character diversity.
- No major predictable pattern detected.

Recommendations:
- Use at least 12-16 characters.
```

**Generator:**

```text
Select an option: 2
Length: 18
Include Uppercase? [Y/N]: Y
Include Lowercase? [Y/N]: Y
Include Numbers? [Y/N]: Y
Include Symbols? [Y/N]: Y

Generated Password:
Q6qX2|9=X0oW;mKL&P
```

## Security considerations

- Passwords are always read with `getpass` and never echoed or
  printed.
- Passwords are never written to logs.
- Reports (PDF/JSON) never contain the plaintext password — only
  metadata (score, classification, length, character-type flags,
  entropy, findings, recommendations, and policy results).
- Password generation uses the `secrets` module exclusively, which
  is cryptographically secure (unlike the `random` module).
- Report directory paths are validated before use; invalid paths,
  permission errors, and file-write failures are caught and reported
  clearly instead of crashing the program.
- All known error cases — empty passwords, invalid menu choices,
  invalid lengths, no character categories selected, invalid
  directories, permission errors, invalid report formats, and
  `Ctrl+C` interruption — are handled gracefully, returning the user
  to the appropriate menu rather than crashing.

## Report generation

After most operations, you'll be asked:

```text
Generate security report? [Y/N]:
```

If `Y`, you'll choose a format (PDF, JSON, or both) and a directory.
The directory is created automatically if it doesn't exist (after
validation). Filenames are generated automatically with a timestamp,
e.g.:

```text
Password_Security_Report_2026-09-26_13-25-30.pdf
Password_Security_Report_2026-09-26_13-25-30.json
```

## Future integration with CyberCore

The engine is structured so it can be imported as a package into the
larger CyberCore framework without modification, e.g.:

```python
from password_security_engine.analyzer import PasswordAnalyzer
from password_security_engine.generator import PasswordGenerator, GeneratorOptions
from password_security_engine.improver import PasswordImprover
from password_security_engine.policy import PasswordPolicy, PasswordPolicyChecker
from password_security_engine.reports import build_report_data, save_json_report, save_pdf_report
```

Because every module works with plain dataclasses (`AnalysisResult`,
`GeneratorOptions`, `ImprovementResult`, `PolicyCheckResult`) rather
than printing directly to the terminal, CyberCore's own UI layer
(CLI, future GUI, or API) can call into any of these modules and
render the results however it needs to — `main.py` is the only
module tied to terminal I/O.

This mirrors the structure of the companion **Encryption Engine**
module, so both can eventually sit side by side as peer components
inside CyberCore's top-level package.
