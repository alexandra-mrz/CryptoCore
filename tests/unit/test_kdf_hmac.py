"""Проверка бинарного результата HMAC для KDF."""

import unittest

from cryptocore.kdf.pbkdf2 import hmac_sha256


class TestKDFHMAC(unittest.TestCase):
    def test_rfc4231_case_one(self):
        result = hmac_sha256(bytes([11]) * 20, b"Hi There")
        self.assertEqual(result, bytes.fromhex(
            "b0344c61d8db38535ca8afceaf0bf12b"
            "881dc200c9833da726e9376c2e32cff7"
        ))
