import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptocore.cli_parser import build_derive_parser


class TestCLIDerive(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.folder = Path(self.temp_dir.name)

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, "-m", "cryptocore", "derive", *arguments],
            capture_output=True,
        )

    def test_known_result(self):
        result = self.run_cli(
            "--password", "password",
            "--salt", "73616c74",
            "--iterations", "2",
            "--length", "32",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.decode().strip(),
            "ae4d0c95af6b46d32d0adff928f06dd0"
            "2a303f8ef3c251dfd6e2d85a95474c43 73616c74",
        )

    def test_default_parameters(self):
        args = build_derive_parser().parse_args(
            ["--password", "password"]
        )

        self.assertEqual(args.algorithm, "pbkdf2")
        self.assertEqual(args.iterations, 100000)
        self.assertEqual(args.length, 32)
        self.assertIsNone(args.salt)

    def test_generated_salt(self):
        result = self.run_cli(
            "--password", "password",
            "--iterations", "2",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        key_hex, salt_hex = result.stdout.decode().split()

        salt = bytes.fromhex(salt_hex)
        key = bytes.fromhex(key_hex)

        self.assertEqual(len(salt), 16)
        self.assertEqual(len(key), 32)
        self.assertEqual(
            key,
            hashlib.pbkdf2_hmac("sha256", b"password", salt, 2, 32),
        )

    def test_binary_output(self):
        output = self.folder / "derived.key"

        result = self.run_cli(
            "--password", "password",
            "--salt", "73616c74",
            "--iterations", "2",
            "--length", "17",
            "--output", str(output),
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"Salt: 73616c74", result.stderr)
        self.assertEqual(
            output.read_bytes(),
            hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 2, 17),
        )

    def test_generated_salt_with_output(self):
        output = self.folder / "generated.key"

        result = self.run_cli(
            "--password", "password",
            "--iterations", "2",
            "--output", str(output),
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")

        salt_line = result.stderr.decode().strip()
        self.assertTrue(salt_line.startswith("Salt: "))
        salt = bytes.fromhex(salt_line.removeprefix("Salt: "))

        self.assertEqual(len(salt), 16)
        self.assertEqual(
            output.read_bytes(),
            hashlib.pbkdf2_hmac("sha256", b"password", salt, 2, 32),
        )

    def test_special_password(self):
        password = "Пароль с пробелами! $ & ' \""

        result = self.run_cli(
            "--password", password,
            "--salt", "00010203",
            "--iterations", "2",
            "--length", "32",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        key_hex, salt_hex = result.stdout.decode().split()

        self.assertEqual(salt_hex, "00010203")
        self.assertEqual(
            bytes.fromhex(key_hex),
            hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                bytes.fromhex(salt_hex),
                2,
                32,
            ),
        )

    def test_invalid_salt(self):
        for salt in ("abc", "fixedappsalt", "00 11"):
            with self.subTest(salt=salt):
                result = self.run_cli(
                    "--password", "password",
                    "--salt", salt,
                    "--iterations", "2",
                )

                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")

    def test_invalid_numeric_parameters(self):
        cases = [
            ("--iterations", "0"),
            ("--iterations", "-1"),
            ("--iterations", "abc"),
            ("--length", "0"),
            ("--length", "-1"),
            ("--length", "1.5"),
        ]

        for option, value in cases:
            with self.subTest(option=option, value=value):
                result = self.run_cli(
                    "--password", "password",
                    "--salt", "00",
                    option, value,
                )

                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")

    def test_missing_password(self):
        result = self.run_cli("--iterations", "2")
        self.assertEqual(result.returncode, 2)

    def test_unknown_algorithm(self):
        result = self.run_cli(
            "--password", "password",
            "--algorithm", "unknown",
        )
        self.assertEqual(result.returncode, 2)

    def test_output_error(self):
        result = self.run_cli(
            "--password", "password",
            "--salt", "00",
            "--iterations", "2",
            "--output", str(self.folder),
        )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()