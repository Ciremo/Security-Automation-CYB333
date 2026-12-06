#!/usr/bin/env python3

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from password_analyzer import (
    load_common_passwords,
    normalize_password,
    check_common_password,
    find_common_password_match,
    check_repeated_characters,
    check_sequences,
    analyze_password,
    generate_recommendations,
    main,
)


class TestPasswordAnalyzer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        """Create a small, predictable dictionary for the unit tests."""

        cls.default_test_directory = tempfile.TemporaryDirectory()
        cls.default_dictionary_path = (
            Path(cls.default_test_directory.name) / "common_passwords.txt"
        )
        cls.default_dictionary_path.write_text(
            "password\npassword123\n",
            encoding="utf-8"
        )
        cls.common_passwords = load_common_passwords(
            cls.default_dictionary_path
        )

    @classmethod
    def tearDownClass(cls):
        cls.default_test_directory.cleanup()

    # --------------------------------------
    # Test 1: Password normalization
    # --------------------------------------

    def test_password_normalization(self):
        result = normalize_password("P@ssw0rd")
        self.assertEqual(result, "password")

    # --------------------------------------
    # Test 2: Common password detection
    # --------------------------------------

    def test_common_password_detection(self):
        result = check_common_password(
            "password123",
            self.common_passwords
        )
        self.assertTrue(result)

    # --------------------------------------
    # Test 3: Character substitution detection
    # --------------------------------------

    def test_password_substitution(self):
        result = check_common_password(
            "p@ssword",
            self.common_passwords
        )
        self.assertTrue(result)

    # --------------------------------------
    # Test 4: Uncommon password detection
    # --------------------------------------

    def test_uncommon_password(self):
        result = check_common_password(
            "Cedar-River!Orbit-72",
            self.common_passwords
        )
        self.assertFalse(result)

    # --------------------------------------
    # Test 5: Repeated character detection
    # --------------------------------------

    def test_repeated_characters(self):
        result = check_repeated_characters("Mango!!!!Tree2026")
        self.assertTrue(result)

    # --------------------------------------
    # Test 6: No repeated characters
    # --------------------------------------

    def test_no_repeated_characters(self):
        result = check_repeated_characters("Cedar-River!Orbit-72")
        self.assertFalse(result)

    # --------------------------------------
    # Test 7: Predictable sequence detection
    # --------------------------------------

    def test_predictable_sequence(self):
        result = check_sequences("Blue1234!Garden")
        self.assertTrue(result)

    # --------------------------------------
    # Test 8: Reverse sequence detection
    # --------------------------------------

    def test_reverse_sequence(self):
        result = check_sequences("Garden4321!")
        self.assertTrue(result)

    # --------------------------------------
    # Test 9: Strong rating
    # --------------------------------------

    def test_strong_password_rating(self):
        results = analyze_password(
            "Cedar-River!Orbit-72",
            self.common_passwords
        )
        self.assertEqual(results["strength"], "Strong")

    # --------------------------------------
    # Test 10: Weak rating
    # --------------------------------------

    def test_weak_password_rating(self):
        results = analyze_password(
            "password123",
            self.common_passwords
        )
        self.assertEqual(results["strength"], "Weak")

    # --------------------------------------
    # Test 11: Moderate rating
    # --------------------------------------

    def test_moderate_password_rating(self):
        results = analyze_password(
            "Mango!!!!Tree2026",
            self.common_passwords
        )
        self.assertEqual(results["strength"], "Moderate")

    # --------------------------------------
    # Test 12: Recommendation generation
    # --------------------------------------

    def test_recommendations(self):
        results = analyze_password(
            "Mango!!!!Tree2026",
            self.common_passwords
        )
        recommendations = generate_recommendations(results)

        self.assertTrue(
            any("repeated" in item.lower()
                for item in recommendations)
        )

    # --------------------------------------
    # Test 13: Missing dictionary file
    # --------------------------------------

    def test_missing_password_dictionary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            missing_file = Path(temp_dir) / "missing.txt"

            with self.assertRaises(FileNotFoundError):
                load_common_passwords(missing_file)

    # ======================================
    # Six additional external-dictionary tests
    # ======================================

    # Test 14: Load entries from a custom dictionary
    def test_custom_dictionary_loading(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            dictionary = Path(temp_dir) / "custom.txt"
            dictionary.write_text(
                "# Example entries\nRedPanda2026!\n\nBlueTulip77!\n",
                encoding="utf-8"
            )

            words = load_common_passwords(dictionary)

            self.assertEqual(
                words,
                {
                    normalize_password("RedPanda2026!"),
                    normalize_password("BlueTulip77!"),
                }
            )

    # Test 15: Detect a password from a custom dictionary
    def test_custom_dictionary_detection(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            dictionary = Path(temp_dir) / "custom.txt"
            dictionary.write_text("RedPanda2026!\n", encoding="utf-8")
            words = load_common_passwords(dictionary)

            self.assertTrue(
                check_common_password("RedPanda2026!", words)
            )

    # Test 16: Apply normalization to custom dictionary entries
    def test_custom_dictionary_substitution_detection(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            dictionary = Path(temp_dir) / "custom.txt"
            dictionary.write_text("password\n", encoding="utf-8")
            words = load_common_passwords(dictionary)

            self.assertTrue(check_common_password("p@ssw0rd", words))

    # Test 17: Handle an empty dictionary
    def test_empty_password_dictionary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            dictionary = Path(temp_dir) / "empty.txt"
            dictionary.write_text("# No entries yet\n\n", encoding="utf-8")

            self.assertEqual(load_common_passwords(dictionary), set())

    # Test 18: Use the custom dictionary supplied at the command line
    def test_cli_uses_custom_dictionary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            dictionary = Path(temp_dir) / "custom.txt"
            dictionary.write_text("RedPanda2026!\n", encoding="utf-8")

            output = io.StringIO()

            with patch("password_analyzer.getpass",
                       return_value="RedPanda2026!"):
                with redirect_stdout(output):
                    exit_code = main(["--wordlist", str(dictionary)])

            self.assertEqual(exit_code, 0)
            self.assertIn("Common password: Detected", output.getvalue())

    # Test 19: Report a missing dictionary supplied at the command line
    def test_cli_reports_missing_dictionary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            missing_dictionary = Path(temp_dir) / "does_not_exist.txt"
            output = io.StringIO()

            with patch("password_analyzer.getpass") as mocked_getpass:
                with redirect_stdout(output):
                    exit_code = main(
                        ["--wordlist", str(missing_dictionary)]
                    )

            self.assertEqual(exit_code, 1)
            self.assertIn(
                "Error loading password dictionary",
                output.getvalue()
            )
            mocked_getpass.assert_not_called()


    # ======================================
    # Five additional common-password pattern tests
    # ======================================

    # Test 20: Detect a common password with a numeric/symbol suffix
    def test_common_password_decorated_suffix(self):
        match_type = find_common_password_match(
            "Password123!",
            self.common_passwords
        )
        self.assertEqual(match_type, "decorated")

    # Test 21: Detect a common password with a numeric/symbol prefix
    def test_common_password_decorated_prefix(self):
        match_type = find_common_password_match(
            "2026!password",
            self.common_passwords
        )
        self.assertEqual(match_type, "decorated")

    # Test 22: Detect substitutions combined with added characters
    def test_common_password_substitution_with_suffix(self):
        match_type = find_common_password_match(
            "P@ssw0rd2026!",
            self.common_passwords
        )
        self.assertEqual(match_type, "decorated")

    # Test 23: Detect a common base followed by a word and digits
    def test_common_password_with_extra_word_and_digits(self):
        match_type = find_common_password_match(
            "password123!Extra",
            self.common_passwords
        )
        self.assertEqual(match_type, "decorated")

    # Test 24: Do not flag a common word followed only by letters
    def test_common_word_with_letters_only_is_not_decorated(self):
        match_type = find_common_password_match(
            "passwordmanager",
            self.common_passwords
        )
        self.assertIsNone(match_type)


if __name__ == "__main__":
    unittest.main()
