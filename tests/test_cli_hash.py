import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class TestCLIHash(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.directory = Path(self.temp_dir.name)
        self.input_file = self.directory / "input file.bin"
        self.output_file = self.directory / "hash.txt"

    def run_cli(self, *arguments, input_data=None):
        return subprocess.run(
            [sys.executable, "-m", "cryptocore", "dgst", *arguments],
            input=input_data,
            capture_output=True,
        )

    def test_hash_files(self):
        algorithms = {
            "sha256": hashlib.sha256,
            "sha3-256": hashlib.sha3_256,
        }

        # Пустой файл, короткое сообщение и файл больше порции чтения.
        for data in (b"", b"abc", bytes(range(256)) * 40):
            self.input_file.write_bytes(data)

            for name, reference in algorithms.items():
                with self.subTest(algorithm=name, size=len(data)):
                    result = self.run_cli(
                        "--algorithm", name,
                        "--input", str(self.input_file),
                    )

                    expected = (
                        f"{reference(data).hexdigest()}  {self.input_file}"
                    )

                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        result.stdout.decode().splitlines(),
                        [expected],
                    )
                    self.assertEqual(result.stderr, b"")

    def test_output_file(self):
        data = b"abc"
        self.input_file.write_bytes(data)

        for name, reference in (
            ("sha256", hashlib.sha256),
            ("sha3-256", hashlib.sha3_256),
        ):
            with self.subTest(algorithm=name):
                result = self.run_cli(
                    "--algorithm", name,
                    "--input", str(self.input_file),
                    "--output", str(self.output_file),
                )

                expected = (
                    f"{reference(data).hexdigest()}  {self.input_file}\n"
                )

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr, b"")
                self.assertEqual(
                    self.output_file.read_text(encoding="utf-8"),
                    expected,
                )

    def test_standard_input(self):
        data = b"\x00abc\r\n\xff"

        for name, reference in (
            ("sha256", hashlib.sha256),
            ("sha3-256", hashlib.sha3_256),
        ):
            with self.subTest(algorithm=name):
                result = self.run_cli(
                    "--algorithm", name,
                    "--input", "-",
                    input_data=data,
                )

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    result.stdout.decode().splitlines(),
                    [f"{reference(data).hexdigest()}  -"],
                )
                self.assertEqual(result.stderr, b"")

    def test_reject_encryption_arguments(self):
        self.input_file.write_bytes(b"abc")

        forbidden_arguments = [
            ("--key", "00" * 16),
            ("--mode", "cbc"),
            ("--encrypt",),
            ("--decrypt",),
            ("--iv", "00" * 16),
        ]

        for arguments in forbidden_arguments:
            with self.subTest(arguments=arguments):
                result = self.run_cli(
                    "--algorithm", "sha256",
                    "--input", str(self.input_file),
                    *arguments,
                )

                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"unrecognized arguments", result.stderr)

    def test_missing_input_file(self):
        result = self.run_cli(
            "--algorithm", "sha256",
            "--input", str(self.directory / "missing.bin"),
        )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertNotEqual(result.stderr, b"")

    def test_output_error(self):
        self.input_file.write_bytes(b"abc")

        # Нельзя записать обычный файл по пути существующей папки.
        result = self.run_cli(
            "--algorithm", "sha256",
            "--input", str(self.input_file),
            "--output", str(self.directory),
        )

        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertNotEqual(result.stderr, b"")

    def test_required_arguments(self):
        for arguments in (
            (),
            ("--algorithm", "sha256"),
            ("--input", str(self.input_file)),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_cli(*arguments)

                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"required", result.stderr)

    def test_unknown_algorithm(self):
        result = self.run_cli(
            "--algorithm", "unknown",
            "--input", str(self.input_file),
        )

        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"invalid choice", result.stderr)


if __name__ == "__main__":
    unittest.main()