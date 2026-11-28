"""PBKDF2-HMAC-SHA256 на основе собственного HMAC."""

from cryptocore.mac.hmac import HMAC


HASH_LENGTH = 32
MAX_KEY_LENGTH = ((1 << 32) - 1) * HASH_LENGTH


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    mac = HMAC(key)
    mac.update(message)
    return bytes.fromhex(mac.digest())


def pbkdf2_hmac_sha256(
    password: bytes,
    salt: bytes,
    iterations: int = 100000,
    dklen: int = 32,
) -> bytes:
    if not isinstance(password, bytes):
        raise TypeError("Пароль должен передаваться как bytes")

    if not isinstance(salt, bytes):
        raise TypeError("Salt должен передаваться как bytes")

    if type(iterations) is not int or iterations < 1:
        raise ValueError("Число итераций должно быть положительным целым")

    if type(dklen) is not int or not 1 <= dklen <= MAX_KEY_LENGTH:
        raise ValueError(
            f"Длина ключа должна быть целым числом от 1 до {MAX_KEY_LENGTH}"
        )
    template = HMAC(password)

    def prf(message):
        mac = template.copy()
        mac.update(message)
        return bytes.fromhex(mac.digest())

    blocks_needed = (dklen + HASH_LENGTH - 1) // HASH_LENGTH
    derived_key = bytearray()

    for block_number in range(1, blocks_needed + 1):
        # U1 = HMAC(password, salt || номер блока).
        counter = block_number.to_bytes(4, "big")
        previous = prf(salt + counter)
        block = bytearray(previous)

        # Остальные U вычисляются из предыдущего U.
        # Результаты объединяются побитовым XOR.
        for _ in range(1, iterations):
            previous = prf(previous)

            for position in range(HASH_LENGTH):
                block[position] ^= previous[position]

        derived_key.extend(block)

    return bytes(derived_key[:dklen])