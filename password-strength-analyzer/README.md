# Password Strength Analyzer
### Security Automation with Python – CYB333

## 1. Project Overview

The Password Strength Analyzer is a Python-based security automation tool designed to evaluate password strength and identify common weaknesses. The application examines user-provided passwords against a local password dictionary and checks for predictable patterns, repeated characters, common substitutions, and password length.

The goal of this project is to demonstrate how Python can automate basic security assessments, identify potentially weak credentials, and provide recommendations to improve password security.

This project was developed as part of the Security Automation with Python (CYB333) course.

## 2. Features

The Password Strength Analyzer includes the following functionality:

- **Common Password Detection:** Compares passwords against a local dictionary of commonly used passwords.
- **Custom Dictionary Support:** Allows users to supply their own password dictionaries through a command-line argument.
- **Password Normalization:** Detects common character substitutions, such as replacing `a` with `@` or `o` with `0`.
- **Predictable Password Variations:** Identifies certain common passwords modified with numerical or symbolic characters.
- **Repeated Character Detection:** Identifies three or more consecutive repeated characters.
- **Predictable Sequence Detection:** Checks for numerical, alphabetical, and keyboard sequences, including reversed patterns.
- **Password Length Evaluation:** Recommends a minimum length of 15 characters.
- **Strength Categorization:** Classifies passwords as Weak, Moderate, or Strong.
- **Security Recommendations:** Provides suggestions based on detected weaknesses.
- **Error Handling:** Handles missing dictionaries, invalid file paths, empty dictionaries, encoding errors, and interrupted user input.

## 3. Technologies and Python Libraries

The application uses Python's built-in standard library, without requiring additional third-party packages.

| Library | Purpose |
|---|---|
| argparse | Processes command-line arguments |
| getpass | Accepts password input without displaying it in the terminal |
| pathlib | Handles dictionary file paths |
| re | Identifies repeated character patterns |
| unittest | Performs automated testing |
| tempfile | Creates temporary files for testing |
| unittest.mock | Simulates errors and user input during testing |

## 4. Project Structure

```text
password-strength-analyzer/
│
├── password_analyzer.py
│   Main application and password analysis modules
│
├── test_password_analyzer.py
│   Automated unit testing
│
├── common_passwords.txt
│   Default common-password dictionary
│
├── patterntestdict.txt
│   Custom dictionary for pattern testing
│
└── README.md
    Project documentation
```

Additional dictionary files can be supplied when running the application.

## 5. Installation and Setup

### Prerequisites

- Python 3 installed on your system.
- Visual Studio Code or another Python-compatible editor.
- A local copy of the project repository.

### Running the Application

Open a terminal in the `password-strength-analyzer` directory.

To run the application using the default dictionary:

```powershell
python password_analyzer.py
```

To specify a custom password dictionary:

```powershell
python password_analyzer.py --wordlist patterntestdict.txt
```

Dictionary files should contain one password per line. Blank lines and comment lines beginning with `#` are ignored.

### Password Input

The application prompts users to enter a fictional test password. Password input is hidden through Python's `getpass` module.

The program analyzes the password and displays the results without intentionally storing or printing the entered password.

## 6. Password Analysis Methodology

The application evaluates passwords using several checks.

| Analysis | Description |
|---|---|
| Common passwords | Identifies passwords found in the supplied dictionary |
| Character substitutions | Detects predictable replacements such as `P@ssw0rd` |
| Password variations | Identifies certain common passwords with added numbers or symbols |
| Repeated characters | Detects three or more consecutive identical characters |
| Numerical sequences | Detects predictable sequences such as `1234` |
| Alphabetical sequences | Detects predictable alphabetical patterns |
| Keyboard sequences | Detects common keyboard patterns such as `qwer` |
| Password length | Evaluates passwords against the recommended 15-character threshold |

### Strength Categories

The application uses three educational strength categories:

- **Weak:** A common password or predictable variation is detected, or the password is shorter than eight characters.
- **Moderate:** The password does not meet all the conditions for a Strong rating.
- **Strong:** The password contains at least 15 characters and does not trigger the implemented repeated-character or predictable-sequence checks or common-password detection.

These ratings reflect the checks implemented in this project and should not be interpreted as a guarantee of password security.

## 7. Automated Testing

The project includes a dedicated unit testing script to verify the application's functionality.

To execute the tests:

```powershell
python -m unittest -v test_password_analyzer
```

The current implementation includes **32 automated unit tests** covering:

- Password normalization.
- Common password detection.
- Character substitution detection.
- Custom dictionary loading.
- Predictable password variations.
- Repeated character detection.
- Numerical and alphabetical sequences.
- Strength categorization.
- Recommendation generation.
- Missing and invalid dictionary files.
- Empty dictionaries.
- Invalid UTF-8 encoding.
- Permission errors.
- Whitespace-only input.
- Keyboard interruption.
- Unexpected end-of-file handling.

The latest test execution successfully passed all 32 tests.

## 8. Security Considerations and Limitations

Security and privacy were considered throughout the development process.

The application uses hidden terminal input to prevent passwords from being displayed during normal operation. It does not intentionally save passwords to files, transmit them over a network, or include them in application output.

Dictionary files are processed locally, and error handling helps prevent unexpected application termination when encountering invalid files or input.

However, the application has several limitations:

- Detection depends on the contents of the supplied password dictionary.
- It does not connect to online breached-password databases.
- It does not calculate password entropy.
- Its pattern detection uses predefined heuristics rather than comprehensive password-cracking techniques.
- A Strong rating does not guarantee that a password cannot be compromised.

Users should only enter fictional or designated test passwords and should avoid using actual personal credentials during demonstrations.

## 9. Future Improvements

Potential improvements for future development include:

- Expanding predictable password pattern detection.
- Improving the variety of security recommendations.
- Adding additional automated security tests.
- Improving the application's reporting capabilities.

The current project intentionally focuses on reliable core functionality, understandable code, and practical security automation rather than unnecessary complexity.

## 10. Project Purpose and Learning Outcomes

This project demonstrates how Python can be used to automate a basic cybersecurity assessment. Through developing the Password Strength Analyzer, I applied Python programming concepts such as functions, regular expressions, file handling, command-line arguments, exception handling, and automated unit testing.

The project also provided practical experience with modular programming, dictionary-based detection, input validation, and security-focused development practices.

Overall, the Password Strength Analyzer demonstrates how a relatively simple Python application can support security awareness by identifying common password weaknesses and providing actionable recommendations.

---

**Project:** Password Strength Analyzer  
**Language:** Python  
**Testing Framework:** unittest