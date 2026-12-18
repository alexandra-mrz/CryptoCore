"""Проверка очистки буфера пароля после получения ключа."""

import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from cryptocore.cli_parser import derive_main
from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256
from cryptocore.kdf.hkdf import derive_key


class TrackedBuffer(bytearray):
    """Сохраняет ссылки на временные буферы для проверки."""

    buffers = []

    def __init__(self, *args):
        super().__init__(*args)
        self.buffers.append(self)


class TestMemorySecurity(unittest.TestCase):
    def setUp(self):
        self.arguments = [
            "--password", "SecretPassword123!",
            "--salt", "00112233445566778899aabbccddeeff",
            "--iterations", "2",
            "--length", "32",
        ]

    def test_password_cleared_after_success(self):
        with patch(
            "cryptocore.cli_parser.pbkdf2_hmac_sha256",
            wraps=pbkdf2_hmac_sha256,
        ) as derive:
            with redirect_stdout(io.StringIO()):
                result = derive_main(self.arguments)

            self.assertEqual(result, 0)
            password = derive.call_args.args[0]

            self.assertIsInstance(password, bytearray)
            self.assertGreater(len(password), 0)
            self.assertEqual(password, bytes(len(password)))

    def test_password_cleared_after_error(self):
        with patch(
            "cryptocore.cli_parser.pbkdf2_hmac_sha256",
            side_effect=RuntimeError("Test error"),
        ) as derive:
            with self.assertRaises(RuntimeError):
                derive_main(self.arguments)

            password = derive.call_args.args[0]

            self.assertIsInstance(password, bytearray)
            self.assertGreater(len(password), 0)
            self.assertEqual(password, bytes(len(password)))

    def test_pbkdf2_buffers_cleared(self):
        TrackedBuffer.buffers.clear()

        with patch(
            "cryptocore.kdf.pbkdf2.bytearray",
            TrackedBuffer,
            create=True,
        ):
            key = pbkdf2_hmac_sha256(
                b"password", b"salt", 2, 48
            )

        self.assertEqual(len(key), 48)
        self.assertNotEqual(key, bytes(48))
        self.assertEqual(len(TrackedBuffer.buffers), 2)

        for buffer in TrackedBuffer.buffers:
            self.assertGreater(len(buffer), 0)
            self.assertEqual(buffer, bytes(len(buffer)))

    def test_hierarchy_buffer_cleared(self):
        TrackedBuffer.buffers.clear()

        with patch(
            "cryptocore.kdf.hkdf.bytearray",
            TrackedBuffer,
            create=True,
        ):
            key = derive_key(bytes(range(32)), "encryption", 48)

        self.assertEqual(len(key), 48)
        self.assertNotEqual(key, bytes(48))
        self.assertEqual(len(TrackedBuffer.buffers), 1)

        buffer = TrackedBuffer.buffers[0]
        self.assertGreater(len(buffer), 0)
        self.assertEqual(buffer, bytes(len(buffer)))


if __name__ == "__main__":
    unittest.main()