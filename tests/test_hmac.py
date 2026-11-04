import hashlib
import hmac
import unittest

from cryptocore.mac.hmac import HMAC


class TestHMAC(unittest.TestCase):
    def test_key_lengths(self):
        data = b"Test message"

        for size in (0, 1, 16, 63, 64, 65, 100, 131):
            with self.subTest(key_size=size):
                key = bytes(range(size))

                hasher = HMAC(key)
                hasher.update(data)

                expected = hmac.new(key, data, hashlib.sha256).hexdigest()
                self.assertEqual(hasher.digest(), expected)

    def test_empty_message(self):
        key = b"test key"
        hasher = HMAC(key)

        expected = hmac.new(key, b"", hashlib.sha256).hexdigest()
        self.assertEqual(hasher.digest(), expected)

    def test_update_in_parts(self):
        key = b"test key"
        data = bytes(range(256)) * 40
        expected = hmac.new(key, data, hashlib.sha256).hexdigest()

        for chunk_size in (1, 7, 63, 64, 65, 8192):
            with self.subTest(chunk_size=chunk_size):
                hasher = HMAC(key)

                for position in range(0, len(data), chunk_size):
                    hasher.update(data[position:position + chunk_size])

                self.assertEqual(hasher.digest(), expected)

    def test_digest_preserves_state(self):
        key = b"test key"
        hasher = HMAC(key)
        hasher.update(b"abc")

        expected = hmac.new(key, b"abc", hashlib.sha256).hexdigest()
        self.assertEqual(hasher.digest(), expected)
        self.assertEqual(hasher.digest(), expected)

        hasher.update(b"def")

        expected = hmac.new(key, b"abcdef", hashlib.sha256).hexdigest()
        self.assertEqual(hasher.digest(), expected)


if __name__ == "__main__":
    unittest.main()