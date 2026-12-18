"""Проверки вспомогательных операций SHA-256 и SHA3-256."""

import hashlib
import unittest

from cryptocore.hash.sha256 import SHA256, rotate_right
from cryptocore.hash.sha3_256 import SHA3_256, rotate_left


class TestHashHelpers(unittest.TestCase):
    def test_rotations(self):
        self.assertEqual(rotate_right(1, 1), 1 << 31)
        self.assertEqual(rotate_left(1 << 63, 1), 1)

    def test_sha256_padding(self):
        h = SHA256()
        h.update(b"abc")
        self.assertEqual(h.padding(), b"\x80" + bytes(59) + b"\x18")

    def test_sha256_block(self):
        h = SHA256()
        h.process_block(b"abc" + b"\x80" + bytes(59) + b"\x18")
        result = b"".join(word.to_bytes(4, "big") for word in h.h)
        self.assertEqual(result, hashlib.sha256(b"abc").digest())

    def test_sha3_block(self):
        h = SHA3_256()
        h.process_block(bytes(136))
        self.assertEqual(h.digest(), hashlib.sha3_256(bytes(136)).hexdigest())

    def test_sha3_permutation(self):
        h = SHA3_256()
        h.permute()
        self.assertEqual(h.digest(), hashlib.sha3_256(bytes(136)).hexdigest())
