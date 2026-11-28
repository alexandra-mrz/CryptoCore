import unittest
from unittest.mock import patch

from cryptocore.aead.etm import EncryptThenMAC
from cryptocore.modes.gcm import AuthenticationError


class TestEncryptThenMAC(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(48))
        self.message = b"Secret message"
        self.aad = b"Header"
        self.etm = EncryptThenMAC(self.key)
        self.encrypted = self.etm.encrypt(self.message, self.aad)

    def test_round_trip(self):
        result = self.etm.decrypt(self.encrypted, self.aad)
        self.assertEqual(result, self.message)

    def test_empty_message_and_aad(self):
        encrypted = self.etm.encrypt(b"")

        self.assertEqual(len(encrypted), 56)
        self.assertEqual(self.etm.decrypt(encrypted), b"")

    def test_wrong_aad(self):
        with self.assertRaises(AuthenticationError):
            self.etm.decrypt(self.encrypted, b"Wrong header")

    def test_wrong_keys(self):
        # Отдельно меняем ключ AES и ключ HMAC.
        for position in (0, 16):
            with self.subTest(position=position):
                wrong_key = bytearray(self.key)
                wrong_key[position] ^= 1
                other = EncryptThenMAC(bytes(wrong_key))

                if position == 16:
                    with self.assertRaises(AuthenticationError):
                        other.decrypt(self.encrypted, self.aad)
                else:
                    result = other.decrypt(self.encrypted, self.aad)
                    self.assertNotEqual(result, self.message)

    def test_tampered_data(self):
        # Проверяем каждый бит IV, длины, шифротекста и тега.
        for position in range(len(self.encrypted)):
            for bit in range(8):
                with self.subTest(position=position, bit=bit):
                    tampered = bytearray(self.encrypted)
                    tampered[position] ^= 1 << bit

                    with self.assertRaises(AuthenticationError):
                        self.etm.decrypt(bytes(tampered), self.aad)

    def test_no_decryption_before_authentication(self):
        with patch("cryptocore.aead.etm.ctr_decrypt") as decrypt:
            with self.assertRaises(AuthenticationError):
                self.etm.decrypt(self.encrypted, b"Wrong header")

            decrypt.assert_not_called()

    def test_aad_in_parts(self):
        chunks = (self.aad[i:i + 2] for i in range(0, len(self.aad), 2))
        result = self.etm.decrypt(self.encrypted, chunks)

        self.assertEqual(result, self.message)

    def test_unique_ivs(self):
        ivs = {
            self.etm.encrypt(b"")[:16]
            for _ in range(1000)
        }
        self.assertEqual(len(ivs), 1000)

    def test_invalid_key_length(self):
        for length in (0, 16, 32, 47, 49):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    EncryptThenMAC(bytes(length))

    def test_short_input(self):
        for length in (0, 16, 24, 55):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    self.etm.decrypt(bytes(length))


if __name__ == "__main__":
    unittest.main()