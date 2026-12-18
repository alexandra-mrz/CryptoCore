import hashlib
import io
import unittest
from contextlib import redirect_stdout

from cryptocore.cli_parser import derive_main


class TestDeriveSalt(unittest.TestCase):
    def test_1000_generated_salts(self):
        salts = set()

        for number in range(1000):
            with self.subTest(number=number):
                output = io.StringIO()

                with redirect_stdout(output):
                    exit_code = derive_main([
                        "--password", "test-password",
                        "--iterations", "1",
                        "--length", "32",
                    ])

                self.assertEqual(exit_code, 0)

                key_hex, salt_hex = output.getvalue().split()
                key = bytes.fromhex(key_hex)
                salt = bytes.fromhex(salt_hex)

                self.assertEqual(len(salt), 16)
                self.assertNotIn(salt, salts)
                salts.add(salt)

                expected = hashlib.pbkdf2_hmac(
                    "sha256",
                    b"test-password",
                    salt,
                    1,
                    32,
                )
                self.assertEqual(key, expected)

        self.assertEqual(len(salts), 1000)


if __name__ == "__main__":
    unittest.main()