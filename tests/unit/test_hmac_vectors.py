import unittest

from cryptocore.mac.hmac import HMAC


class TestHMACVectors(unittest.TestCase):
    def test_rfc4231_full_digest(self):
        vectors = [
            (
                1,
                b"\x0b" * 20,
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b"
                "881dc200c9833da726e9376c2e32cff7",
            ),
            (
                2,
                b"Jefe",
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c7"
                "5a003f089d2739839dec58b964ec3843",
            ),
            (
                3,
                b"\xaa" * 20,
                b"\xdd" * 50,
                "773ea91e36800e46854db8ebd09181a7"
                "2959098b3ef8c122d9635514ced565fe",
            ),
            (
                4,
                bytes(range(1, 26)),
                b"\xcd" * 50,
                "82558a389a443c0ea4cc819899f2083a"
                "85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                6,
                b"\xaa" * 131,
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f"
                "8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                7,
                b"\xaa" * 131,
                (
                    b"This is a test using a larger than block-size key "
                    b"and a larger than block-size data. The key needs to "
                    b"be hashed before being used by the HMAC algorithm."
                ),
                "9b09ffa71b942fcb27635fbcd5b0e944"
                "bfdc63644f0713938a7f51535c3a35e2",
            ),
        ]

        for number, key, data, expected in vectors:
            with self.subTest(case=number):
                hasher = HMAC(key)
                hasher.update(data)
                self.assertEqual(hasher.digest(), expected)

    def test_rfc4231_case5_truncated_digest(self):
        hasher = HMAC(b"\x0c" * 20)
        hasher.update(b"Test With Truncation")

        # В примере 5 RFC опубликованы только первые 128 бит HMAC.
        result = hasher.digest()
        self.assertEqual(len(result), 64)
        self.assertEqual(
            result[:32],
            "a3b6167473100ee06e0c796c2955552b",
        )


if __name__ == "__main__":
    unittest.main()