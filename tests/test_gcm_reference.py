import unittest
from unittest.mock import patch

from Crypto.Cipher import AES

from cryptocore.modes.gcm import (
    GCM,
    AuthenticationError,
    increment_counter,
)


class TestGCMReference(unittest.TestCase):
    def test_reference_encryption(self):
        key = bytes(range(16))

        for nonce_length in (8, 12, 16, 20):
            for message_length in (0, 1, 15, 16, 17, 63, 64):
                for aad_length in (0, 1, 15, 16, 17, 33):
                    with self.subTest(
                        nonce_length=nonce_length,
                        message_length=message_length,
                        aad_length=aad_length,
                    ):
                        nonce = bytes(range(nonce_length))
                        message = bytes(range(message_length))
                        aad = bytes(range(aad_length))

                        reference = AES.new(
                            key,
                            AES.MODE_GCM,
                            nonce=nonce,
                            mac_len=16,
                        )
                        reference.update(aad)
                        ciphertext, tag = reference.encrypt_and_digest(message)

                        actual = GCM(key, nonce).encrypt(message, aad)

                        self.assertEqual(actual, nonce + ciphertext + tag)
                        self.assertEqual(
                            GCM(key, nonce).decrypt(actual, aad),
                            message,
                        )

    def test_no_plaintext_decryption_on_failure(self):
        key = bytes(range(16))
        encrypted = GCM(key).encrypt(b"Secret message", b"Header")

        # GCTR нужен для вычисления ожидаемого тега.
        # При неверном теге второго вызова для расшифрования быть не должно.
        from cryptocore.modes.gcm import gctr

        with patch(
            "cryptocore.modes.gcm.gctr",
            wraps=gctr,
        ) as tracked_gctr:
            with self.assertRaises(AuthenticationError):
                GCM(key).decrypt(encrypted, b"Wrong header")

            self.assertEqual(tracked_gctr.call_count, 1)
            self.assertEqual(len(tracked_gctr.call_args.args[2]), 16)

    def test_counter_wrap(self):
        prefix = bytes(range(12))
        counter = prefix + b"\xff\xff\xff\xff"

        self.assertEqual(
            increment_counter(counter),
            prefix + bytes(4),
        )


if __name__ == "__main__":
    unittest.main()