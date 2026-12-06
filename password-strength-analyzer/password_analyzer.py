#!/usr/bin/env python3

import argparse # Parse optional command-line arguments
from getpass import getpass # Securely prompt for password input without echoing to the console
from pathlib import Path # Import Path class for handling file paths
import re # Import regular expressions module for pattern matching

# This script is a password strength analyzer that evaluates the security of user-provided passwords based on various criteria, including common password detection, repeated characters, and predictable sequences. It provides recommendations for improving password strength without revealing the actual password entered by the user.
# ==========================================
# PASSWORD STRENGTH ANALYZER
# Configuration
# ==========================================

COMMON_PASSWORDS_FILE = Path(__file__).with_name(
    "common_passwords.txt"                          # Local common-password dictionary
)

MIN_RECOMMENDED_LENGTH = 15                         # Minimum recommended password length for strong security


# Common character substitutions used in weak passwords.
SUBSTITUTIONS = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s"
})


# This mapping is used to normalize passwords by replacing common substitutions with their standard characters, allowing for better detection of weak passwords that use predictable character replacements.
# ==========================================
# MODULE 1: PASSWORD NORMALIZATION
# ==========================================

def normalize_password(password):
    """
    Normalize passwords to identify predictable
    character substitutions.
    """

    return password.casefold().translate(SUBSTITUTIONS)

# This function takes a password as input, converts it to lowercase (casefold), and applies the character substitutions defined in the SUBSTITUTIONS mapping. This normalization helps in detecting weak passwords that use common substitutions, making it easier to compare against a list of common passwords.
# ==========================================
# MODULE 2: LOAD COMMON PASSWORDS
# ==========================================

def load_common_passwords(file_path):
    """
    Load a UTF-8 common-password dictionary.

    Missing files, directories, unreadable files, invalid UTF-8 data,
    and dictionaries without usable entries are reported as errors.
    Blank lines and comment lines beginning with # are ignored.
    """

    dictionary_path = Path(file_path)

    if not dictionary_path.exists():
        raise FileNotFoundError(
            f"Password dictionary not found: {dictionary_path}"
        )

    if not dictionary_path.is_file():
        raise IsADirectoryError(
            f"Expected a dictionary file, but received a directory: "
            f"{dictionary_path}"
        )

    with dictionary_path.open("r", encoding="utf-8") as file:
        passwords = {
            normalize_password(line.strip())
            for line in file
            if line.strip() and not line.lstrip().startswith("#")
        }

    if not passwords:
        raise ValueError(
            f"Password dictionary contains no usable entries: "
            f"{dictionary_path}"
        )

    return passwords

# This function reads a file containing a list of common passwords, normalizes each password using the normalize_password function, and returns a set of normalized passwords. It ignores empty lines and comments (lines starting with '#'). If the specified file does not exist, it raises a FileNotFoundError.
# ==========================================
# MODULE 3: COMMON PASSWORD DETECTION
# ==========================================

def find_common_password_match(password, common_passwords):
    """
    Identify exact common-password matches and predictable variants.

    A variant is detected when a common password appears at the beginning
    or end of the entered password and the remaining characters include
    digits or symbols. This is a heuristic, not a complete password
    strength assessment method.
    """

    normalized = normalize_password(password)

    # First check for an exact match after common substitution normalization.
    if normalized in common_passwords:
        return "exact"

    raw_password = password.casefold()

    # Check prefixes and suffixes for a common password with added
    # numbers or symbols, such as password123! or 2026!password.
    for split_position in range(4, len(raw_password) - 3):
        prefix = normalize_password(raw_password[:split_position])
        suffix = normalize_password(raw_password[split_position:])

        suffix_has_decoration = any(
            not character.isalpha()
            for character in raw_password[split_position:]
        )
        prefix_has_decoration = any(
            not character.isalpha()
            for character in raw_password[:split_position]
        )

        if prefix in common_passwords and suffix_has_decoration:
            return "decorated"

        if suffix in common_passwords and prefix_has_decoration:
            return "decorated"

    return None


def check_common_password(password, common_passwords):
    """
    Return True for exact common-password matches or detected variants.
    """

    return find_common_password_match(password, common_passwords) is not None

# This function checks if a given password, after normalization, exists in the set of common passwords. It returns True if the password is found in the common passwords set, indicating that it is weak, and False otherwise.
# ==========================================
# MODULE 4: REPEATED CHARACTER DETECTION
# ==========================================

def check_repeated_characters(password):
    """
    Detect three or more consecutive repeated characters.
    """

    return re.search(r"(.)\1{2,}", password) is not None

# This function uses a regular expression to check for three or more consecutive repeated characters in the password. It returns True if such a pattern is found, indicating a potential weakness in the password, and False otherwise.
# ==========================================
# MODULE 5: PREDICTABLE SEQUENCE DETECTION
# ==========================================

def check_sequences(password):
    """
    Detect predictable alphabetical, numerical,
    and keyboard sequences of four or more characters.
    """

    patterns = [
        "0123456789",
        "abcdefghijklmnopqrstuvwxyz",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm"
    ]

    password = password.casefold()

    for pattern in patterns:

        for index in range(len(pattern) - 3):

            sequence = pattern[index:index + 4]

            if sequence in password:
                return True

            if sequence[::-1] in password:
                return True

    return False

# This function checks for predictable sequences of four or more characters in the password. It looks for sequences in numerical, alphabetical, and common keyboard patterns. The function returns True if any such sequence is found, indicating a potential weakness, and False otherwise.
# ==========================================
# MODULE 6: PASSWORD ANALYSIS
# ==========================================

def analyze_password(password, common_passwords):
    """
    Evaluate password characteristics and assign
    an educational strength rating.
    """

    common_match_type = find_common_password_match(
        password, common_passwords
    )
    common_match = common_match_type is not None

    repeated = check_repeated_characters(password)

    sequence = check_sequences(password)

    length = len(password)

    issues = []

    if common_match:
        issues.append("Matches a common password or a predictable variant.")

    if length < MIN_RECOMMENDED_LENGTH:
        issues.append(
            f"Password is shorter than {MIN_RECOMMENDED_LENGTH} characters."
        )

    if repeated:
        issues.append("Contains repeated consecutive characters.")

    if sequence:
        issues.append("Contains a predictable character sequence.")

    # Determine the educational strength rating.

    if common_match or length < 8:
        strength = "Weak"

    elif (
        length >= MIN_RECOMMENDED_LENGTH
        and not repeated
        and not sequence
    ):
        strength = "Strong"

    else:
        strength = "Moderate"

    return {
        "length": length,
        "strength": strength,
        "common_match": common_match,
        "common_match_type": common_match_type,
        "repeated": repeated,
        "sequence": sequence,
        "issues": issues
    }

# This function analyzes the password based on various criteria, including common password matches, length, repeated characters, and predictable sequences. It compiles a list of identified issues and assigns an educational strength rating (Weak, Moderate, or Strong) based on the analysis. The results are returned as a dictionary containing the analysis details.
# ==========================================
# MODULE 7: SECURITY RECOMMENDATIONS
# ==========================================

def generate_recommendations(results):
    """
    Generate suggestions based on identified weaknesses.
    """

    recommendations = []

    if results["common_match"]:
        recommendations.append(
            "Avoid common passwords and predictable substitutions."
        )

    if results["length"] < MIN_RECOMMENDED_LENGTH:
        recommendations.append(
            "Consider using a longer password or passphrase."
        )

    if results["repeated"]:
        recommendations.append(
            "Avoid repeated character patterns."
        )

    if results["sequence"]:
        recommendations.append(
            "Avoid predictable numerical, alphabetical, "
            "or keyboard sequences."
        )

    if not recommendations:
        recommendations.append(
            "No obvious weaknesses were detected by these checks."
        )

    return recommendations

# This function generates security recommendations based on the analysis results. It provides suggestions to improve password strength, such as avoiding common passwords, using longer passwords, and avoiding repeated characters or predictable sequences. If no weaknesses are detected, it indicates that the password appears strong based on the checks performed.
# ==========================================
# MODULE 8: DISPLAY RESULTS
# ==========================================

def display_results(results, recommendations):
    """
    Display the analysis without revealing the password.
    """

    print("\n========== ANALYSIS RESULTS ==========")

    print(f"Password length: {results['length']} characters")

    print(f"Strength rating: {results['strength']}")

    print("\nSecurity checks:")

    common_status = (
        "Detected" if results["common_match"] else "Not detected"
    )

    if results.get("common_match_type") == "decorated":
        common_status += " (predictable variant)"

    print("Common password:", common_status)

    print(
        "Repeated characters:",
        "Detected" if results["repeated"] else "Not detected"
    )

    print(
        "Predictable sequences:",
        "Detected" if results["sequence"] else "Not detected"
    )

    if results["issues"]:

        print("\nIdentified weaknesses:")

        for issue in results["issues"]:
            print(f"- {issue}")

    print("\nRecommendations:")

    for recommendation in recommendations:
        print(f"- {recommendation}")

    print("\n======================================")

# This function displays the results of the password analysis in a user-friendly format. It shows the password length, strength rating, and the outcomes of various security checks (common password detection, repeated characters, and predictable sequences). It also lists any identified weaknesses and provides recommendations for improving password security, all without revealing the actual password entered by the user.
# ==========================================
# MODULE 9: MAIN PROGRAM
# ==========================================

def parse_arguments(argv=None):
    """
    Parse command-line options.

    The user can supply an external password dictionary with --wordlist.
    If no path is supplied, the bundled common-password dictionary is used.
    """

    parser = argparse.ArgumentParser(
        description="Analyze a fictional test password for common weaknesses."
    )

    parser.add_argument(
        "--wordlist",
        type=Path,
        default=COMMON_PASSWORDS_FILE,
        help="Path to a custom password dictionary (one password per line)."
    )

    return parser.parse_args(argv)


def main(argv=None):

    args = parse_arguments(argv)

    print("\nPASSWORD STRENGTH ANALYZER")
    print("--------------------------")

    try:
        common_passwords = load_common_passwords(args.wordlist)

    except FileNotFoundError as error:
        print(f"ERROR: Password dictionary not found. {error}")
        return 1

    except IsADirectoryError as error:
        print(f"ERROR: The wordlist path must point to a file. {error}")
        return 1

    except PermissionError as error:
        print(f"ERROR: Permission denied when reading the dictionary. {error}")
        return 1

    except UnicodeDecodeError:
        print(
            "ERROR: The password dictionary is not valid UTF-8. "
            "Please provide a UTF-8 text file."
        )
        return 1

    except ValueError as error:
        print(f"ERROR: {error}")
        return 1

    except OSError as error:
        print(f"ERROR: Unable to read the password dictionary. {error}")
        return 1

    print("Enter a fictional test password.")
    print("Your input will not be displayed or stored.")

    try:
        password = getpass("\nEnter password: ")

    except KeyboardInterrupt:
        print("\nInput cancelled. Exiting Password Strength Analyzer.")
        return 130

    except EOFError:
        print("\nInput ended unexpectedly. Exiting Password Strength Analyzer.")
        return 1

    if not password or not password.strip():
        print("ERROR: Password cannot be empty or whitespace only.")
        return 1

    results = analyze_password(
        password, common_passwords
    )

    recommendations = generate_recommendations(results)

    display_results(results, recommendations)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
