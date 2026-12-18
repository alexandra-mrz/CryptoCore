"""Проверка совместимости хеш-функций с системными утилитами."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class TestHashTools(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.file = Path(self.temp_dir.name) / "input.bin"

    def get_hash(self, algorithm):
        result = subprocess.run(
            [
                sys.executable, "-m", "cryptocore", "dgst",
                "--algorithm", algorithm,
                "--input", str(self.file),
            ],
            capture_output=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.split()[0].decode()

    def test_sha256sum(self):
        for data in (b"", b"abc", bytes(range(256)) * 40):
            with self.subTest(length=len(data)):
                self.file.write_bytes(data)

                result = subprocess.run(
                    ["sha256sum"],
                    input=data,
                    capture_output=True,
                )

                self.assertEqual(result.returncode, 0, result.stderr)

                expected = result.stdout.split()[0].decode()
                actual = self.get_hash("sha256")

                self.assertEqual(actual, expected)

    def test_openssl_sha3_256(self):
        for data in (b"", b"abc", bytes(range(256)) * 40):
            with self.subTest(length=len(data)):
                self.file.write_bytes(data)

                result = subprocess.run(
                    ["openssl", "dgst", "-sha3-256", "-binary"],
                    input=data,
                    capture_output=True,
                )

                self.assertEqual(result.returncode, 0, result.stderr)

                expected = result.stdout.hex()
                actual = self.get_hash("sha3-256")

                self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()