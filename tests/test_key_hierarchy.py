import hashlib
import hmac
import unittest

from cryptocore.kdf.hkdf import derive_key
from cryptocore.kdf.pbkdf2 import MAX_KEY_LENGTH


def reference_derive_key(master_key, context, length):
    """Эталон на основе стандартного HMAC."""
    context_bytes = context.encode("utf-8")
    result = bytearray()

    for counter in range(1, (length + 31) // 32 + 1):
        message = context_bytes + counter.to_bytes(4, "big")
        result.extend(
            hmac.new(master_key, message, hashlib.sha256).digest()
        )

    return bytes(result[:length])


class TestKeyHierarchy(unittest.TestCase):
    def test_deterministic_result(self):
        master = bytes(range(32))

        first = derive_key(master, "encryption", 32)
        second = derive_key(master, "encryption", 32)

        self.assertEqual(first, second)

    def test_different_contexts(self):
        master = bytes(range(32))
        contexts = ("encryption", "authentication", "backup")

        keys = [derive_key(master, context, 32) for context in contexts]

        self.assertEqual(len(set(keys)), len(contexts))

    def test_lengths_1_to_100(self):
        master = bytes(range(32))

        for length in range(1, 101):
            with self.subTest(length=length):
                actual = derive_key(master, "encryption", length)
                expected = reference_derive_key(
                    master, "encryption", length
                )

                self.assertEqual(len(actual), length)
                self.assertEqual(actual, expected)

    def test_unicode_context(self):
        master = bytes(range(32))
        context = "ключ для шифрования"

        self.assertEqual(
            derive_key(master, context, 48),
            reference_derive_key(master, context, 48),
        )

    def test_master_key_lengths(self):
        for length in (0, 1, 16, 32, 64, 100):
            with self.subTest(length=length):
                master = bytes(range(length))

                self.assertEqual(
                    derive_key(master, "authentication", 40),
                    reference_derive_key(master, "authentication", 40),
                )

    def test_invalid_length(self):
        for length in (0, -1, 1.5, "32", True, MAX_KEY_LENGTH + 1):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    derive_key(bytes(32), "encryption", length)

    def test_invalid_input_types(self):
        with self.assertRaises(TypeError):
            derive_key("master", "encryption", 32)

        with self.assertRaises(TypeError):
            derive_key(bytes(32), b"encryption", 32)


if __name__ == "__main__":
    unittest.main()