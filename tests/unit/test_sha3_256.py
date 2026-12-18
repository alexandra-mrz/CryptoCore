import hashlib
import unittest

from cryptocore.hash.sha3_256 import SHA3_256


class TestSHA3_256(unittest.TestCase):
    def test_known_vectors(self):
        vectors = [
            (
                b"",
                "a7ffc6f8bf1ed76651c14756a061d662"
                "f580ff4de43b49fa82d80a4b80f8434a",
            ),
            (
                b"abc",
                "3a985da74fe225b2045c172d6bd390bd"
                "855f086e3e9d525b46bfe24511431532",
            ),
        ]

        for data, expected in vectors:
            with self.subTest(data=data):
                hasher = SHA3_256()
                hasher.update(data)
                self.assertEqual(hasher.digest(), expected)

    def test_block_boundaries(self):
        # Проверяем дополнение перед границей блока и после неё.
        for size in (1, 134, 135, 136, 137, 270, 271, 272, 273):
            with self.subTest(size=size):
                data = bytes(i % 256 for i in range(size))
                hasher = SHA3_256()
                hasher.update(data)

                self.assertEqual(
                    hasher.digest(),
                    hashlib.sha3_256(data).hexdigest(),
                )

    def test_update_in_parts(self):
        data = bytes(range(256)) * 5
        expected = hashlib.sha3_256(data).hexdigest()

        for chunk_size in (1, 7, 64, 135, 136, 137, 256):
            with self.subTest(chunk_size=chunk_size):
                hasher = SHA3_256()

                for position in range(0, len(data), chunk_size):
                    hasher.update(data[position:position + chunk_size])

                self.assertEqual(hasher.digest(), expected)

    def test_digest_preserves_state(self):
        hasher = SHA3_256()
        hasher.update(b"abc")
        expected = hashlib.sha3_256(b"abc").hexdigest()

        self.assertEqual(hasher.digest(), expected)
        self.assertEqual(hasher.digest(), expected)

        hasher.update(b"def")
        self.assertEqual(
            hasher.digest(),
            hashlib.sha3_256(b"abcdef").hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()