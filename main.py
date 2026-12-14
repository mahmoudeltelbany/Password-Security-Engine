"""
main.py

CyberCore Password Security Engine - CLI entry point.

Run with:
    python main.py
"""

from __future__ import annotations

from getpass import getpass
from typing import Optional

from analyzer import AnalysisResult, PasswordAnalyzer
from generator import GeneratorOptions, PasswordGenerator
from improver import PasswordImprover
from policy import PasswordPolicy, PasswordPolicyChecker
from reports import build_report_data, save_json_report, save_pdf_report
from utils import prompt_yes_no, prompt_int

BANNER = """\
========================================
        CYBERCORE
   Password Security Engine
========================================

1. Password Strength Test
2. Password Generator
3. Password Improvement
4. Password Policy Check
5. Exit
"""


def main() -> None:
    """Run the interactive main menu loop."""
    analyzer = PasswordAnalyzer()
    generator = PasswordGenerator()
    improver = PasswordImprover()
    policy_checker = PasswordPolicyChecker()

    while True:
        print(BANNER)
        choice = input("Select an option: ").strip()

        try:
            if choice == "1":
                run_strength_test(analyzer)
            elif choice == "2":
                run_password_generator(generator, analyzer)
            elif choice == "3":
                run_password_improvement(improver)
            elif choice == "4":
                run_policy_check(policy_checker, analyzer)
            elif choice == "5":
                print("Goodbye.")
                break
            else:
                print("Invalid option. Please select 1-5.\n")
        except KeyboardInterrupt:
            print("\nOperation cancelled. Returning to main menu.\n")
        except ValueError as exc:
            print(f"\n[Error] {exc}\n")
        except OSError as exc:
            print(f"\n[File Error] {exc}\n")
        except Exception as exc:  # noqa: BLE001 - top-level safety net
            print(f"\n[Unexpected Error] Something went wrong. Details: {exc}\n")


# ---------------------------------------------------------------------------
# Menu 1: Password Strength Test
# ---------------------------------------------------------------------------

def run_strength_test(analyzer: PasswordAnalyzer) -> None:
    """Prompt for a password (hidden input) and display its strength analysis."""
    password = getpass("\nEnter password to analyze (input hidden): ")
    if not password:
        print("Password cannot be empty.\n")
        return

    result = analyzer.analyze(password)
    print_analysis(result)

    offer_report(analysis=result)


def print_analysis(result: AnalysisResult) -> None:
    """Print a formatted AnalysisResult to the terminal. Never prints the password."""
    print("\nPassword Analysis")
    print("----------------------------")
    print(f"Score: {result.score}/100")
    print(f"Classification: {result.classification}\n")
    print(f"Length: {result.length}")
    print(f"Uppercase: {'✓' if result.has_uppercase else '✗'}")
    print(f"Lowercase: {'✓' if result.has_lowercase else '✗'}")
    print(f"Numbers: {'✓' if result.has_digit else '✗'}")
    print(f"Special Characters: {'✓' if result.has_special else '✗'}")
    print(f"\nEstimated Entropy: {result.entropy_bits} bits")

    print("\nFindings:")
    for item in result.findings:
        print(f"- {item}")

    print("\nRecommendations:")
    for item in result.recommendations:
        print(f"- {item}")
    print()


# ---------------------------------------------------------------------------
# Menu 2: Password Generator
# ---------------------------------------------------------------------------

def run_password_generator(generator: PasswordGenerator, analyzer: PasswordAnalyzer) -> None:
    """Prompt for generation options, generate a password, and offer analysis + report."""
    print("\nPassword Generator")
    print("----------------------------")
    length = prompt_int("Length: ", minimum=4, maximum=128)
    use_upper = prompt_yes_no("Include Uppercase? [Y/N]: ")
    use_lower = prompt_yes_no("Include Lowercase? [Y/N]: ")
    use_digits = prompt_yes_no("Include Numbers? [Y/N]: ")
    use_special = prompt_yes_no("Include Symbols? [Y/N]: ")

    options = GeneratorOptions(
        length=length,
        use_uppercase=use_upper,
        use_lowercase=use_lower,
        use_digits=use_digits,
        use_special=use_special,
    )
    password = generator.generate(options)

    print(f"\nGenerated Password:\n{password}\n")

    result: Optional[AnalysisResult] = None
    if prompt_yes_no("Analyze this generated password? [Y/N]: "):
        result = analyzer.analyze(password)
        print_analysis(result)

    if result is not None:
        offer_report(analysis=result)


# ---------------------------------------------------------------------------
# Menu 3: Password Improvement
# ---------------------------------------------------------------------------

def run_password_improvement(improver: PasswordImprover) -> None:
    """Prompt for an existing password (hidden input) and suggest a stronger replacement."""
    password = getpass("\nEnter password to improve (input hidden): ")
    if not password:
        print("Password cannot be empty.\n")
        return

    result = improver.improve(password)

    print("\nPassword Improvement")
    print("----------------------------")
    print(f"Current Score: {result.analysis.score}/100 ({result.analysis.classification})\n")

    print("Weaknesses Identified:")
    for item in result.weaknesses:
        print(f"- {item}")

    print(f"\nSuggested Stronger Password:\n{result.suggested_password}\n")
    print("(This is a newly generated password, not a modified version of your original.)\n")

    offer_report(analysis=result.analysis)


# ---------------------------------------------------------------------------
# Menu 4: Password Policy Check
# ---------------------------------------------------------------------------

def run_policy_check(policy_checker: PasswordPolicyChecker, analyzer: PasswordAnalyzer) -> None:
    """Prompt for a policy definition and a password, then check compliance."""
    print("\nDefine Password Policy")
    print("----------------------------")
    min_length = prompt_int("Minimum Length: ", minimum=1, maximum=128)
    require_upper = prompt_yes_no("Require Uppercase? [Y/N]: ")
    require_lower = prompt_yes_no("Require Lowercase? [Y/N]: ")
    require_digits = prompt_yes_no("Require Numbers? [Y/N]: ")
    require_special = prompt_yes_no("Require Special Characters? [Y/N]: ")

    policy = PasswordPolicy(
        minimum_length=min_length,
        require_uppercase=require_upper,
        require_lowercase=require_lower,
        require_digits=require_digits,
        require_special=require_special,
    )

    password = getpass("\nEnter password to check against policy (input hidden): ")
    if not password:
        print("Password cannot be empty.\n")
        return

    result = policy_checker.check(password, policy)

    print("\nPassword Policy Result")
    print("----------------------------")
    for label, passed in result.checks:
        print(f"{label:<20} {'✓' if passed else '✗'}")
    print(f"\nStatus: {'PASS' if result.passed else 'FAIL'}")

    if result.recommendations:
        print("\nRecommendation:")
        for item in result.recommendations:
            print(f"- {item}")
    print()

    analysis = analyzer.analyze(password)
    offer_report(analysis=analysis, policy_result=result)


# ---------------------------------------------------------------------------
# Report generation flow
# ---------------------------------------------------------------------------

def offer_report(analysis: AnalysisResult, policy_result: object = None) -> None:
    """Offer to generate a JSON/PDF/both report for the given analysis (+ optional policy result)."""
    if not prompt_yes_no("Generate security report? [Y/N]: "):
        print("Report generation skipped.\n")
        return

    print("\nSelect report format:\n")
    print("1. PDF")
    print("2. JSON")
    print("3. Both")
    format_choice = input("\nChoice: ").strip()

    if format_choice not in ("1", "2", "3"):
        print("Invalid report format selected. Report generation skipped.\n")
        return

    directory = input("Enter the directory where the report should be saved: ").strip()

    report_data = build_report_data(analysis=analysis, policy_result=policy_result)

    try:
        saved_paths = []
        if format_choice in ("1", "3"):
            saved_paths.append(save_pdf_report(report_data, directory))
        if format_choice in ("2", "3"):
            saved_paths.append(save_json_report(report_data, directory))

        print("\nReport(s) saved:")
        for path in saved_paths:
            print(f"- {path}")
        print()
    except ValueError as exc:
        print(f"\n[Invalid Path] {exc}\n")
    except OSError as exc:
        print(f"\n[File Error] {exc}\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nInterrupted. Exiting CyberCore Password Security Engine.")
