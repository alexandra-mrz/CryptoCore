import unittest

from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256


class TestHashAvalanche(unittest.TestCase):
    def test_one_bit_change(self):
        original = b"Hello, world!"

        modified = bytearray(original)
        modified[0] ^= 1
        modified = bytes(modified)

        for hash_class in (SHA256, SHA3_256):
            with self.subTest(algorithm=hash_class.__name__):
                first = hash_class()
                first.update(original)
                first_hash = first.digest()

                second = hash_class()
                second.update(modified)
                second_hash = second.digest()

                difference = int(first_hash, 16) ^ int(second_hash, 16)
                changed_bits = bin(difference).count("1")

                self.assertGreater(changed_bits, 100)
                self.assertLess(changed_bits, 156)


if __name__ == "__main__":
    unittest.main()