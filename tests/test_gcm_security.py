import unittest

from cryptocore.modes.gcm import GCM, AuthenticationError


class TestGCMSecurity(unittest.TestCase):
    def setUp(self):
        self.key = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.plaintext = b"Secret message for GCM"
        self.aad = b"Associated data"
        self.encrypted = GCM(self.key).encrypt(self.plaintext, self.aad)

    def test_round_trip(self):
        result = GCM(self.key).decrypt(self.encrypted, self.aad)
        self.assertEqual(result, self.plaintext)

    def test_wrong_aad(self):
        with self.assertRaises(AuthenticationError):
            GCM(self.key).decrypt(self.encrypted, b"Wrong AAD")

    def test_tampered_ciphertext(self):
        tampered = bytearray(self.encrypted)
        tampered[12] ^= 1

        with self.assertRaises(AuthenticationError):
            GCM(self.key).decrypt(bytes(tampered), self.aad)

    def test_tampered_tag(self):
        tampered = bytearray(self.encrypted)
        tampered[-1] ^= 1

        with self.assertRaises(AuthenticationError):
            GCM(self.key).decrypt(bytes(tampered), self.aad)

    def test_tampered_nonce(self):
        tampered = bytearray(self.encrypted)
        tampered[0] ^= 1

        with self.assertRaises(AuthenticationError):
            GCM(self.key).decrypt(bytes(tampered), self.aad)

    def test_wrong_key(self):
        wrong_key = bytes.fromhex("10112233445566778899aabbccddeeff")

        with self.assertRaises(AuthenticationError):
            GCM(wrong_key).decrypt(self.encrypted, self.aad)

    def test_empty_aad(self):
        encrypted = GCM(self.key).encrypt(self.plaintext)
        result = GCM(self.key).decrypt(encrypted)
        self.assertEqual(result, self.plaintext)

    def test_empty_plaintext(self):
        encrypted = GCM(self.key).encrypt(b"", self.aad)

        self.assertEqual(len(encrypted), 12 + 16)
        self.assertEqual(GCM(self.key).decrypt(encrypted, self.aad), b"")

    def test_unique_nonces(self):
        gcm = GCM(self.key)
        nonces = set()

        for _ in range(1000):
            encrypted = gcm.encrypt(b"")
            nonces.add(encrypted[:12])

        self.assertEqual(len(nonces), 1000)

    def test_aad_in_parts(self):
        nonce = bytes(12)
        aad = bytes(range(256)) * 3

        expected = GCM(self.key, nonce).encrypt(self.plaintext, aad)

        chunks = (
            aad[offset:offset + 7]
            for offset in range(0, len(aad), 7)
        )
        actual = GCM(self.key, nonce).encrypt(self.plaintext, chunks)

        self.assertEqual(actual, expected)

        chunks = (
            aad[offset:offset + 11]
            for offset in range(0, len(aad), 11)
        )
        self.assertEqual(
            GCM(self.key).decrypt(actual, chunks),
            self.plaintext,
        )


if __name__ == "__main__":
    unittest.main()