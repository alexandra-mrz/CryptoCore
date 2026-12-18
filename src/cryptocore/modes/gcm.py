"""Режим GCM: шифрование с проверкой подлинности."""
from Crypto.Cipher import AES
from secrets import compare_digest
from cryptocore.csprng import generate_random_bytes

def multiply_gf(x: int, y: int) -> int:
    """Умножение двух 128-битных элементов поля GF(2^128)."""
    result = 0
    value = y

    for bit in range(127, -1, -1):
        if (x >> bit) & 1:
            result ^= value

        if value & 1:
            value = (value >> 1) ^ 0xE1000000000000000000000000000000
        else:
            value >>= 1

    return result

class GHASH:
    """Обработка данных блоками по 16 байт."""

    def __init__(self, h: bytes):
        """Инициализирует GHASH с 16-байтным ключом хеширования."""
        if len(h) != 16:
            raise ValueError("Ключ GHASH должен содержать 16 байт")

        self.h = int.from_bytes(h, "big")
        self.value = 0
        self.buffer = b""

    def _process_block(self, block: bytes):
        """Обрабатывает один 128-битный блок в поле Галуа."""
        block_value = int.from_bytes(block, "big")
        self.value = multiply_gf(self.value ^ block_value, self.h)

    def update(self, data: bytes):
        """Обрабатывает очередную часть данных и сохраняет остаток блока."""
        offset = 0

        # Дополняем остаток от предыдущего вызова.
        if self.buffer:
            needed = 16 - len(self.buffer)
            self.buffer += data[:needed]
            offset = min(needed, len(data))

            if len(self.buffer) == 16:
                self._process_block(self.buffer)
                self.buffer = b""

        # Обрабатываем полные блоки без копирования всего сообщения.
        while offset + 16 <= len(data):
            self._process_block(data[offset:offset + 16])
            offset += 16

        self.buffer += data[offset:]

    def pad(self):
        """Дополняем неполный блок нулями."""
        if self.buffer:
            self._process_block(self.buffer.ljust(16, b"\x00"))
            self.buffer = b""

    def digest(self) -> bytes:
        """Возвращаем результат, не изменяя состояние."""
        value = self.value

        if self.buffer:
            block = self.buffer.ljust(16, b"\x00")
            value = multiply_gf(
                value ^ int.from_bytes(block, "big"),
                self.h,
            )

        return value.to_bytes(16, "big")
def increment_counter(counter: bytes) -> bytes:
    """Увеличиваем последние 32 бита счётчика."""
    value = int.from_bytes(counter[-4:], "big")
    value = (value + 1) & 0xFFFFFFFF
    return counter[:12] + value.to_bytes(4, "big")


def gctr(key: bytes, counter: bytes, data: bytes) -> bytes:
    """Шифрование или расшифрование данных счётчиком GCM."""
    if len(key) != 16:
        raise ValueError("Ключ AES-128 должен содержать 16 байт")

    if len(counter) != 16:
        raise ValueError("Счётчик должен содержать 16 байт")

    aes = AES.new(key, AES.MODE_ECB)
    result = bytearray()

    for offset in range(0, len(data), 16):
        block = data[offset:offset + 16]
        gamma = aes.encrypt(counter)

        result.extend(
            byte ^ gamma_byte
            for byte, gamma_byte in zip(block, gamma)
        )

        counter = increment_counter(counter)

    return bytes(result)

class AuthenticationError(ValueError):
    """Ошибка проверки подлинности данных."""


class GCM:
    """Режим AES-GCM с поддержкой AAD и 128-битного тега."""

    def __init__(self, key: bytes, nonce=None):
        """Инициализирует GCM с ключом AES-128 и необязательным nonce."""
        if len(key) != 16:
            raise ValueError("Ключ AES-128 должен содержать 16 байт")

        if nonce is not None and not nonce:
            raise ValueError("Nonce не должен быть пустым")

        self.key = key
        self.fixed_nonce = nonce
        self.nonce = nonce

        aes = AES.new(key, AES.MODE_ECB)
        self.h = aes.encrypt(bytes(16))

    def _initial_counter(self, nonce: bytes) -> bytes:
        """Вычисляет начальный счётчик J0 из nonce."""
        if len(nonce) == 12:
            return nonce + b"\x00\x00\x00\x01"

        # Nonce другой длины обрабатываем через GHASH.
        hasher = GHASH(self.h)
        hasher.update(nonce)
        hasher.pad()
        hasher.update(bytes(8) + (len(nonce) * 8).to_bytes(8, "big"))
        return hasher.digest()

    def _authentication_tag(self, j0, ciphertext, aad):
        """Вычисляет тег аутентификации для шифротекста и AAD."""
        hasher = GHASH(self.h)
        aad_length = 0

        # Принимаем обычные bytes или последовательность частей.
        chunks = (aad,) if isinstance(aad, bytes) else aad

        for chunk in chunks:
            aad_length += len(chunk)
            hasher.update(chunk)

        hasher.pad()

        hasher.update(ciphertext)
        hasher.pad()

        lengths = (
            (aad_length * 8).to_bytes(8, "big")
            + (len(ciphertext) * 8).to_bytes(8, "big")
        )
        hasher.update(lengths)

        return gctr(self.key, j0, hasher.digest())

    def encrypt(self, plaintext: bytes, aad=b"") -> bytes:
        """Шифрует данные и возвращает nonce, шифротекст и тег."""
        # Ограничение длины открытого текста в GCM.
        if len(plaintext) > (1 << 36) - 32:
            raise ValueError("Сообщение слишком длинное для GCM")

        # При обычном использовании каждый вызов получает новый nonce.
        nonce = self.fixed_nonce
        if nonce is None:
            nonce = generate_random_bytes(12)

        self.nonce = nonce
        j0 = self._initial_counter(nonce)

        ciphertext = gctr(
            self.key,
            increment_counter(j0),
            plaintext,
        )
        tag = self._authentication_tag(j0, ciphertext, aad)

        return nonce + ciphertext + tag

    def decrypt(self, data: bytes, aad=b"") -> bytes:
        """Проверяет тег аутентификации перед расшифрованием данных."""
        nonce_length = (
            len(self.fixed_nonce)
            if self.fixed_nonce is not None
            else 12
        )

        if len(data) < nonce_length + 16:
            raise ValueError("Недостаточно данных: нужны nonce и тег GCM")

        nonce = data[:nonce_length]
        ciphertext = data[nonce_length:-16]
        tag = data[-16:]

        if self.fixed_nonce is not None:
            if not compare_digest(nonce, self.fixed_nonce):
                raise AuthenticationError(
                    "Authentication failed: nonce mismatch"
                )

        if len(ciphertext) > (1 << 36) - 32:
            raise ValueError("Сообщение слишком длинное для GCM")

        j0 = self._initial_counter(nonce)
        expected_tag = self._authentication_tag(j0, ciphertext, aad)

        if not compare_digest(tag, expected_tag):
            raise AuthenticationError(
                "Authentication failed: AAD mismatch or ciphertext tampered"
            )

        # Расшифровываем только после успешной проверки тега.
        return gctr(self.key, increment_counter(j0), ciphertext)