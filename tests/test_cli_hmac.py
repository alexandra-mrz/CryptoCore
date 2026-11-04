import hashlib
import hmac
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class TestCLIHMAC(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.directory = Path(self.temp_dir.name)
        self.input_file = self.directory / "message.bin"
        self.mac_file = self.directory / "message.hmac"
        self.key = "00112233445566778899aabbccddeeff"
        self.input_file.write_bytes(b"Original message")

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, "-m", "cryptocore", "dgst", *arguments],
            capture_output=True,
        )

    def run_hmac(self, *arguments, key=None):
        if key is None:
            key = self.key

        return self.run_cli(
            "--algorithm", "sha256",
            "--hmac",
            "--key", key,
            "--input", str(self.input_file),
            *arguments,
        )

    def save_hmac(self):
        result = self.run_hmac("--output", str(self.mac_file))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"")

    def test_output_and_key_lengths(self):
        for size in (0, 1, 16, 64, 100):
            with self.subTest(key_size=size):
                key = bytes(range(size))
                result = self.run_hmac(key=key.hex())

                expected = hmac.new(
                    key,
                    self.input_file.read_bytes(),
                    hashlib.sha256,
                ).hexdigest()

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    result.stdout.decode().splitlines(),
                    [f"{expected}  {self.input_file}"],
                )
                self.assertEqual(result.stderr, b"")

    def test_save_and_verify(self):
        self.save_hmac()

        expected = hmac.new(
            bytes.fromhex(self.key),
            self.input_file.read_bytes(),
            hashlib.sha256,
        ).hexdigest()

        self.assertEqual(
            self.mac_file.read_text(encoding="utf-8"),
            f"{expected}  {self.input_file}\n",
        )

        result = self.run_hmac("--verify", str(self.mac_file))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"[OK]", result.stdout)
        self.assertEqual(result.stderr, b"")

    def test_modified_file(self):
        self.save_hmac()

        data = bytearray(self.input_file.read_bytes())
        data[0] ^= 1
        self.input_file.write_bytes(data)

        result = self.run_hmac("--verify", str(self.mac_file))

        self.assertEqual(result.returncode, 1)
        self.assertIn(b"[ERROR]", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_wrong_key(self):
        self.save_hmac()

        result = self.run_hmac(
            "--verify", str(self.mac_file),
            key="10112233445566778899aabbccddeeff",
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn(b"[ERROR]", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_empty_file(self):
        self.input_file.write_bytes(b"")

        result = self.run_hmac()
        expected = hmac.new(
            bytes.fromhex(self.key), b"", hashlib.sha256
        ).hexdigest()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.decode().splitlines(),
            [f"{expected}  {self.input_file}"],
        )

        self.save_hmac()
        result = self.run_hmac("--verify", str(self.mac_file))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_verify_whitespace_and_filename(self):
        self.save_hmac()
        digest = self.mac_file.read_text(encoding="utf-8").split()[0]

        self.mac_file.write_text(
            f" \t{digest.upper()} \t another filename.bin\n",
            encoding="utf-8",
        )

        result = self.run_hmac("--verify", str(self.mac_file))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"[OK]", result.stdout)

    def test_invalid_expected_hmac(self):
        for content in ("", "xyz file.bin", "00 file.bin"):
            with self.subTest(content=content):
                self.mac_file.write_text(content, encoding="utf-8")

                result = self.run_hmac("--verify", str(self.mac_file))

                self.assertEqual(result.returncode, 1)
                self.assertNotEqual(result.stderr, b"")
                self.assertEqual(result.stdout, b"")

    def test_missing_verify_file(self):
        result = self.run_hmac("--verify", str(self.mac_file))

        self.assertEqual(result.returncode, 1)
        self.assertNotEqual(result.stderr, b"")

    def test_hmac_requires_key(self):
        result = self.run_cli(
            "--algorithm", "sha256",
            "--hmac",
            "--input", str(self.input_file),
        )

        self.assertEqual(result.returncode, 2)
        self.assertNotEqual(result.stderr, b"")

    def test_invalid_key(self):
        for key in ("0", "zz", "00 11"):
            with self.subTest(key=key):
                result = self.run_hmac(key=key)

                self.assertEqual(result.returncode, 2)
                self.assertNotEqual(result.stderr, b"")

    def test_key_and_verify_require_hmac(self):
        for arguments in (
            ("--key", self.key),
            ("--verify", str(self.mac_file)),
        ):
            with self.subTest(arguments=arguments):
                result = self.run_cli(
                    "--algorithm", "sha256",
                    "--input", str(self.input_file),
                    *arguments,
                )

                self.assertEqual(result.returncode, 2)
                self.assertNotEqual(result.stderr, b"")

    def test_hmac_rejects_sha3(self):
        result = self.run_cli(
            "--algorithm", "sha3-256",
            "--hmac",
            "--key", self.key,
            "--input", str(self.input_file),
        )

        self.assertEqual(result.returncode, 2)
        self.assertNotEqual(result.stderr, b"")


if __name__ == "__main__":
    unittest.main()