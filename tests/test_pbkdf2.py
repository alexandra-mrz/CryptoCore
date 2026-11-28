import hashlib
import unittest

from cryptocore.kdf.pbkdf2 import (
    MAX_KEY_LENGTH,
    pbkdf2_hmac_sha256,
)


class TestPBKDF2(unittest.TestCase):
    def test_known_answers(self):
        # Ожидаемые значения для PBKDF2-HMAC-SHA256.
        cases = [
            (
                1,
                "120fb6cffcf8b32c43e7225256c4f837"
                "a86548c92ccc35480805987cb70be17b",
            ),
            (
                2,
                "ae4d0c95af6b46d32d0adff928f06dd0"
                "2a303f8ef3c251dfd6e2d85a95474c43",
            ),
            (
                4096,
                "c5e478d59288c841aa530db6845c4c8d"
                "962893a001ce4e11a4963873aa98134a",
            ),
        ]

        for iterations, expected in cases:
            with self.subTest(iterations=iterations):
                actual = pbkdf2_hmac_sha256(
                    b"password", b"salt", iterations, 32
                )
                self.assertEqual(actual.hex(), expected)

    def test_lengths_1_to_100(self):
        for length in range(1, 101):
            with self.subTest(length=length):
                actual = pbkdf2_hmac_sha256(
                    b"password", b"salt", 2, length
                )
                expected = hashlib.pbkdf2_hmac(
                    "sha256", b"password", b"salt", 2, length
                )

                self.assertEqual(len(actual), length)
                self.assertEqual(actual, expected)

    def test_password_and_salt_lengths(self):
        cases = [
            (b"", b""),
            (b"", b"salt"),
            (b"password", b""),
            (b"pass\x00word", b"sa\x00lt"),
            (b"P" * 64, b"S" * 64),
            (b"P" * 100, b"S" * 200),
            (b"P" * 1024, b"S" * 1024),
            ("пароль 🔑".encode("utf-8"), bytes(range(256))),
        ]

        for password, salt in cases:
            with self.subTest(
                password_length=len(password),
                salt_length=len(salt),
            ):
                actual = pbkdf2_hmac_sha256(password, salt, 3, 40)
                expected = hashlib.pbkdf2_hmac(
                    "sha256", password, salt, 3, 40
                )
                self.assertEqual(actual, expected)

    def test_deterministic_result(self):
        first = pbkdf2_hmac_sha256(b"password", b"salt", 10, 32)
        second = pbkdf2_hmac_sha256(b"password", b"salt", 10, 32)

        self.assertEqual(first, second)

    def test_invalid_iterations(self):
        for iterations in (0, -1, 1.5, "2", True):
            with self.subTest(iterations=iterations):
                with self.assertRaises(ValueError):
                    pbkdf2_hmac_sha256(
                        b"password", b"salt", iterations, 32
                    )

    def test_invalid_length(self):
        for length in (0, -1, 1.5, "32", True, MAX_KEY_LENGTH + 1):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    pbkdf2_hmac_sha256(
                        b"password", b"salt", 1, length
                    )

    def test_invalid_input_types(self):
        with self.assertRaises(TypeError):
            pbkdf2_hmac_sha256("password", b"salt", 1, 32)

        with self.assertRaises(TypeError):
            pbkdf2_hmac_sha256(b"password", "salt", 1, 32)


if __name__ == "__main__":
    unittest.main()