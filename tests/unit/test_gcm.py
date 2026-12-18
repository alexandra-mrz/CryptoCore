"""Модульные тесты компонентов GCM."""

import unittest

from cryptocore.modes.gcm import (
    AuthenticationError,
    GCM,
    GHASH,
    gctr,
    multiply_gf,
)


class TestGCM(unittest.TestCase):
    def test_multiply_gf(self):
        x = int("0388dace60b6a392f328c2b971b2fe78", 16)
        y = int("66e94bd4ef8a2c3b884cfa59ca342b2e", 16)

        expected = int("5e2ec746917062882c85b0685353deb7", 16)

        self.assertEqual(multiply_gf(x, y), expected)
        self.assertEqual(multiply_gf(x, 0), 0)

    def test_ghash_invalid_key(self):
        with self.assertRaises(ValueError):
            GHASH(bytes(15))

    def test_ghash_incomplete_block(self):
        h = bytes.fromhex("66e94bd4ef8a2c3b884cfa59ca342b2e")

        first = GHASH(h)
        first.update(b"abc")

        second = GHASH(h)
        second.update(b"abc" + bytes(13))

        self.assertEqual(first.digest(), second.digest())

    def test_ghash_preserves_state(self):
        h = bytes(range(16))

        first = GHASH(h)
        first.update(b"abc")
        first.digest()
        first.update(b"def")

        second = GHASH(h)
        second.update(b"abcdef")

        self.assertEqual(first.digest(), second.digest())

    def test_gctr_known_answer(self):
        key = bytes(16)
        counter = bytes(12) + (2).to_bytes(4, "big")

        result = gctr(key, counter, bytes(16))

        self.assertEqual(
            result.hex(),
            "0388dace60b6a392f328c2b971b2fe78",
        )

    def test_gctr_invalid_key(self):
        with self.assertRaises(ValueError):
            gctr(bytes(15), bytes(16), b"message")

    def test_gctr_invalid_counter(self):
        with self.assertRaises(ValueError):
            gctr(bytes(16), bytes(15), b"message")

    def test_invalid_key(self):
        with self.assertRaises(ValueError):
            GCM(bytes(15))

    def test_empty_nonce(self):
        with self.assertRaises(ValueError):
            GCM(bytes(16), b"")

    def test_nonce_mismatch(self):
        key = bytes(range(16))
        nonce = bytes(range(12))

        encrypted = GCM(key, nonce).encrypt(b"message")

        with self.assertRaises(AuthenticationError):
            GCM(key, bytes(12)).decrypt(encrypted)


if __name__ == "__main__":
    unittest.main()