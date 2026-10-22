import hashlib
import unittest

from cryptocore.hash.sha256 import SHA256


class TestSHA256(unittest.TestCase):
    def test_known_vectors(self):
        vectors = [
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae"
                "41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223"
                "b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijk"
                b"ijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039"
                "a33ce45964ff2167f6ecedd419db06c1",
            ),
        ]

        for data, expected in vectors:
            with self.subTest(data=data):
                hasher = SHA256()
                hasher.update(data)
                self.assertEqual(hasher.digest(), expected)

    def test_block_boundaries(self):
        # 56 байт — граница, после которой дополнению
        # требуется ещё один блок.
        for size in (1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129):
            with self.subTest(size=size):
                data = bytes(range(size))
                hasher = SHA256()
                hasher.update(data)

                self.assertEqual(
                    hasher.digest(),
                    hashlib.sha256(data).hexdigest(),
                )

    def test_update_in_parts(self):
        data = bytes(range(256)) * 5
        expected = hashlib.sha256(data).hexdigest()

        for chunk_size in (1, 7, 63, 64, 65, 100, 256):
            with self.subTest(chunk_size=chunk_size):
                hasher = SHA256()

                for position in range(0, len(data), chunk_size):
                    hasher.update(data[position:position + chunk_size])

                self.assertEqual(hasher.digest(), expected)

    def test_digest_preserves_state(self):
        hasher = SHA256()
        hasher.update(b"abc")
        expected = hashlib.sha256(b"abc").hexdigest()

        self.assertEqual(hasher.digest(), expected)
        self.assertEqual(hasher.digest(), expected)

        hasher.update(b"def")
        self.assertEqual(
            hasher.digest(),
            hashlib.sha256(b"abcdef").hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()