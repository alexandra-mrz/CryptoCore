import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class TestCLIGCM(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.folder = Path(self.temp_dir.name)

        self.input_file = self.folder / "input.bin"
        self.encrypted_file = self.folder / "encrypted.bin"
        self.output_file = self.folder / "decrypted.bin"

        self.message = b"Hello GCM!"
        self.input_file.write_bytes(self.message)

        self.key = "00112233445566778899aabbccddeeff"
        self.aad = "aabbccddeeff"

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, "-m", "cryptocore", *arguments],
            capture_output=True,
        )

    def encrypt(self, aad=None):
        arguments = [
            "--algorithm", "aes",
            "--mode", "gcm",
            "--encrypt",
            "--key", self.key,
            "--input", str(self.input_file),
            "--output", str(self.encrypted_file),
        ]

        if aad is not None:
            arguments.extend(["--aad", aad])

        result = self.run_cli(*arguments)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.encrypted_file.read_bytes()

    def decrypt(self, aad=None, key=None, iv=None):
        arguments = [
            "--algorithm", "aes",
            "--mode", "gcm",
            "--decrypt",
            "--key", self.key if key is None else key,
            "--input", str(self.encrypted_file),
            "--output", str(self.output_file),
        ]

        if aad is not None:
            arguments.extend(["--aad", aad])

        if iv is not None:
            arguments.extend(["--iv", iv])

        return self.run_cli(*arguments)

    def assert_authentication_failure(self, result):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"Authentication failed", result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertFalse(self.output_file.exists())

    def test_round_trip_and_format(self):
        encrypted = self.encrypt(self.aad)

        self.assertEqual(len(encrypted), 12 + len(self.message) + 16)

        result = self.decrypt(self.aad)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output_file.read_bytes(), self.message)

    def test_wrong_aad(self):
        self.encrypt(self.aad)
        result = self.decrypt("aabbccddeefe")
        self.assert_authentication_failure(result)

    def test_wrong_key(self):
        self.encrypt(self.aad)
        result = self.decrypt(
            self.aad,
            key="10112233445566778899aabbccddeeff",
        )
        self.assert_authentication_failure(result)

    def test_tampered_data(self):
        original = self.encrypt(self.aad)

        # Меняем по одному биту в nonce, шифротексте и теге.
        for position in (0, 12, len(original) - 1):
            with self.subTest(position=position):
                tampered = bytearray(original)
                tampered[position] ^= 1
                self.encrypted_file.write_bytes(tampered)

                result = self.decrypt(self.aad)
                self.assert_authentication_failure(result)

    def test_existing_output_preserved(self):
        self.encrypt(self.aad)
        existing = b"Do not overwrite this file"
        self.output_file.write_bytes(existing)

        result = self.decrypt("aabbccddeefe")

        self.assertEqual(result.returncode, 1)
        self.assertIn(b"Authentication failed", result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(self.output_file.read_bytes(), existing)

    def test_empty_aad(self):
        self.encrypt()
        result = self.decrypt()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output_file.read_bytes(), self.message)

    def test_empty_file(self):
        self.input_file.write_bytes(b"")
        encrypted = self.encrypt(self.aad)

        self.assertEqual(len(encrypted), 28)

        result = self.decrypt(self.aad)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output_file.read_bytes(), b"")

    def test_explicit_nonce(self):
        encrypted = self.encrypt(self.aad)
        nonce = encrypted[:12]

        # С явным --iv входной файл содержит только ciphertext || tag.
        self.encrypted_file.write_bytes(encrypted[12:])
        result = self.decrypt(self.aad, iv=nonce.hex())

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output_file.read_bytes(), self.message)

    def test_invalid_aad(self):
        for aad in ("abc", "wrongaad123"):
            with self.subTest(aad=aad):
                result = self.run_cli(
                    "--algorithm", "aes",
                    "--mode", "gcm",
                    "--encrypt",
                    "--key", self.key,
                    "--input", str(self.input_file),
                    "--output", str(self.encrypted_file),
                    "--aad", aad,
                )

                self.assertEqual(result.returncode, 2)
                self.assertFalse(self.encrypted_file.exists())

    def test_aad_rejected_for_other_modes(self):
        for mode in ("ecb", "cbc", "cfb", "ofb", "ctr"):
            with self.subTest(mode=mode):
                result = self.run_cli(
                    "--algorithm", "aes",
                    "--mode", mode,
                    "--encrypt",
                    "--key", self.key,
                    "--input", str(self.input_file),
                    "--output", str(self.encrypted_file),
                    "--aad", self.aad,
                )

                self.assertEqual(result.returncode, 2)
                self.assertFalse(self.encrypted_file.exists())

    def test_short_input(self):
        self.encrypted_file.write_bytes(bytes(27))
        result = self.decrypt(self.aad)

        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.output_file.exists())

    def test_default_output_names(self):
        result = self.run_cli(
            "--algorithm", "aes",
            "--mode", "gcm",
            "--encrypt",
            "--key", self.key,
            "--input", str(self.input_file),
            "--aad", self.aad,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

        encrypted_file = Path(str(self.input_file) + ".enc")
        self.assertTrue(encrypted_file.is_file())

        result = self.run_cli(
            "--algorithm", "aes",
            "--mode", "gcm",
            "--decrypt",
            "--key", self.key,
            "--input", str(encrypted_file),
            "--aad", self.aad,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

        decrypted_file = Path(str(encrypted_file) + ".dec")
        self.assertEqual(decrypted_file.read_bytes(), self.message)


if __name__ == "__main__":
    unittest.main()