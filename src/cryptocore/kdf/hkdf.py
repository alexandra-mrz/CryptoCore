"""Иерархия ключей по схеме HMAC(master_key, context || counter).

Это схема из задания, а не стандартный HKDF.
"""

from cryptocore.kdf.pbkdf2 import hmac_sha256, MAX_KEY_LENGTH


def derive_key(
    master_key: bytes,
    context: str,
    length: int = 32,
) -> bytes:
    """Получает ключ заданной длины из мастер-ключа и контекста."""
    if not isinstance(master_key, bytes):
        raise TypeError("Master key должен передаваться как bytes")

    if not isinstance(context, str):
        raise TypeError("Контекст должен быть строкой")

    if type(length) is not int or not 1 <= length <= MAX_KEY_LENGTH:
        raise ValueError(
            f"Длина ключа должна быть целым числом от 1 до {MAX_KEY_LENGTH}"
        )

    context_bytes = context.encode("utf-8")
    derived = bytearray()
    counter = 1

    try:
        while len(derived) < length:
            message = context_bytes + counter.to_bytes(4, "big")
            block = hmac_sha256(master_key, message)
            derived.extend(block)
            counter += 1

        return bytes(memoryview(derived)[:length])

    finally:
        # Очищаем временный буфер ключа.
        derived[:] = b"\x00" * len(derived)