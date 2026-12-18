"""Encrypt-then-MAC: AES-CTR и HMAC-SHA256."""

from secrets import compare_digest

from cryptocore.csprng import generate_random_bytes
from cryptocore.mac.hmac import HMAC
from cryptocore.modes.ctr import ctr_encrypt, ctr_decrypt
from cryptocore.modes.gcm import AuthenticationError


class EncryptThenMAC:
    """Аутентифицированное шифрование на основе AES-CTR и HMAC-SHA256."""

    def __init__(self, key: bytes):
        """Разделяет 48 байт ключевого материала на ключи AES и HMAC."""
        if len(key) != 48:
            raise ValueError(
                "Нужно 48 байт: 16 для AES и 32 для HMAC"
            )

        self.encryption_key = key[:16]
        self.mac_key = key[16:]

    def _tag(self, encrypted_data: bytes, aad) -> bytes:
        """Вычисляет HMAC для IV, длины, шифротекста и AAD."""
        mac = HMAC(self.mac_key)
        mac.update(encrypted_data)

        chunks = (aad,) if isinstance(aad, bytes) else aad
        for chunk in chunks:
            mac.update(chunk)

        return bytes.fromhex(mac.digest())

    def encrypt(self, plaintext: bytes, aad=b"") -> bytes:
        """Шифрует данные в режиме CTR и добавляет тег HMAC."""
        iv = generate_random_bytes(16)
        ciphertext = ctr_encrypt(
            plaintext,
            self.encryption_key,
            iv,
        )

        # C содержит IV, длину и сам шифротекст.
        encrypted_data = (
            iv
            + len(ciphertext).to_bytes(8, "big")
            + ciphertext
        )

        # T = HMAC(K_m, C || AAD), результат = C || T.
        tag = self._tag(encrypted_data, aad)
        return encrypted_data + tag

    def decrypt(self, data: bytes, aad=b"") -> bytes:
        """Проверяет HMAC и расшифровывает данные при успешной проверке."""
        # IV: 16 байт, длина: 8 байт, тег: 32 байта.
        if len(data) < 56:
            raise ValueError("Недостаточно данных для Encrypt-then-MAC")

        encrypted_data = data[:-32]
        tag = data[-32:]
        expected_tag = self._tag(encrypted_data, aad)

        if not compare_digest(tag, expected_tag):
            raise AuthenticationError(
                "Authentication failed: AAD mismatch or ciphertext tampered"
            )

        iv = encrypted_data[:16]
        length = int.from_bytes(encrypted_data[16:24], "big")
        ciphertext = encrypted_data[24:]

        if length != len(ciphertext):
            raise ValueError("Некорректная длина шифротекста")

        # Расшифровываем только после проверки HMAC.
        return ctr_decrypt(
            ciphertext,
            self.encryption_key,
            iv,
        )