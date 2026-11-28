import os
import shutil
import subprocess
import unittest
from pathlib import Path

from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256


class TestPBKDF2OpenSSL(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = os.environ.get("OPENSSL_EXE") or shutil.which("openssl")

        if cls.openssl is None:
            git_openssl = Path(
                r"C:\Program Files\Git\usr\bin\openssl.exe"
            )
            if git_openssl.is_file():
                cls.openssl = str(git_openssl)

        if cls.openssl is None:
            raise RuntimeError(
                "OpenSSL не найден. Добавьте его в PATH "
                "или задайте переменную OPENSSL_EXE."
            )

    def test_matches_openssl(self):
        cases = [
            (b"password", b"salt", 1, 32),
            (b"password", b"salt", 2, 32),
            (b"password", b"salt", 1000, 32),
            (b"password", bytes(range(16)), 2, 1),
            (b"password", bytes(range(16)), 2, 100),
            (b"P" * 100, b"S" * 100, 3, 48),
            (b"pass\x00word", b"sa\x00lt", 2, 32),
            ("пароль".encode("utf-8"), bytes(range(16)), 2, 32),
        ]

        for password, salt, iterations, length in cases:
            with self.subTest(
                password_length=len(password),
                salt_length=len(salt),
                iterations=iterations,
                length=length,
            ):
                result = subprocess.run(
                    [
                        self.openssl,
                        "kdf",
                        "-binary",
                        "-keylen", str(length),
                        "-kdfopt", "digest:SHA256",
                        "-kdfopt", f"hexpass:{password.hex()}",
                        "-kdfopt", f"hexsalt:{salt.hex()}",
                        "-kdfopt", f"iter:{iterations}",
                        "-kdfopt", "pkcs5:1",
                        "PBKDF2",
                    ],
                    capture_output=True,
                )

                self.assertEqual(
                    result.returncode, 0, result.stderr
                )
                self.assertEqual(len(result.stdout), length)

                actual = pbkdf2_hmac_sha256(
                    password, salt, iterations, length
                )
                self.assertEqual(actual, result.stdout)


if __name__ == "__main__":
    unittest.main()