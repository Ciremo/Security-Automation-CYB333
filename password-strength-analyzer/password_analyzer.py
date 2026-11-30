#!/usr/bin/env python3

from getpass import getpass
from pathlib import Path
import re


# ==========================================
# PASSWORD STRENGTH ANALYZER
# Configuration
# ==========================================

COMMON_PASSWORDS_FILE = Path(__file__).with_name(
    "common_passwords.txt"
)

MIN_RECOMMENDED_LENGTH = 15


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


# ==========================================
# MODULE 1: PASSWORD NORMALIZATION
# ==========================================

def normalize_password(password):
    """
    Normalize passwords to identify predictable
    character substitutions.
    """

    return password.casefold().translate(SUBSTITUTIONS)


# ==========================================
# MODULE 2: LOAD COMMON PASSWORDS
# ==========================================

def load_common_passwords(file_path):
    """
    Load the local common-password dictionary.
    """

    if not file_path.is_file():
        raise FileNotFoundError(
            f"Password dictionary not found: {file_path}"
        )

    with file_path.open("r", encoding="utf-8") as file:
        return {
            normalize_password(line.strip())
            for line in file
            if line.strip() and not line.lstrip().startswith("#")
        }


# ==========================================
# MODULE 3: COMMON PASSWORD DETECTION
# ==========================================

def check_common_password(password, common_passwords):
    """
    Check whether a password matches a common
    password or predictable substitution.
    """

    normalized = normalize_password(password)

    return normalized in common_passwords


# ==========================================
# MODULE 4: REPEATED CHARACTER DETECTION
# ==========================================

def check_repeated_characters(password):
    """
    Detect three or more consecutive repeated characters.
    """

    return re.search(r"(.)\1{2,}", password) is not None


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


# ==========================================
# MODULE 6: PASSWORD ANALYSIS
# ==========================================

def analyze_password(password, common_passwords):
    """
    Evaluate password characteristics and assign
    an educational strength rating.
    """

    common_match = check_common_password(
        password, common_passwords
    )

    repeated = check_repeated_characters(password)

    sequence = check_sequences(password)

    length = len(password)

    issues = []

    if common_match:
        issues.append("Matches a common password or substitution.")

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
        "repeated": repeated,
        "sequence": sequence,
        "issues": issues
    }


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

    print(
        "Common password:",
        "Detected" if results["common_match"] else "Not detected"
    )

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


# ==========================================
# MODULE 9: MAIN PROGRAM
# ==========================================

def main():

    print("\nPASSWORD STRENGTH ANALYZER")
    print("--------------------------")

    try:
        common_passwords = load_common_passwords(
            COMMON_PASSWORDS_FILE
        )

    except OSError as error:
        print(f"Error loading password dictionary: {error}")
        return 1

    print("Enter a fictional test password.")
    print("Your input will not be displayed or stored.")

    password = getpass("\nEnter password: ")

    if not password:
        print("Error: Password cannot be empty.")
        return 1

    results = analyze_password(
        password, common_passwords
    )

    recommendations = generate_recommendations(results)

    display_results(results, recommendations)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
