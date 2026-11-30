#!/usr/bin/env python3

import unittest
import tempfile
from pathlib import Path

from password_analyzer import (
    COMMON_PASSWORDS_FILE,
    load_common_passwords,
    normalize_password,
    check_common_password,
    check_repeated_characters,
    check_sequences,
    analyze_password,
    generate_recommendations
)


class TestPasswordAnalyzer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        """Load the password dictionary once for testing."""

        cls.common_passwords = load_common_passwords(
            COMMON_PASSWORDS_FILE
        )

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

        result = check_repeated_characters(
            "Mango!!!!Tree2026"
        )

        self.assertTrue(result)

    # --------------------------------------
    # Test 6: No repeated characters
    # --------------------------------------

    def test_no_repeated_characters(self):

        result = check_repeated_characters(
            "Cedar-River!Orbit-72"
        )

        self.assertFalse(result)

    # --------------------------------------
    # Test 7: Predictable sequence detection
    # --------------------------------------

    def test_predictable_sequence(self):

        result = check_sequences(
            "Blue1234!Garden"
        )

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


if __name__ == "__main__":

    unittest.main()
