"""Пример получения ключей из пароля."""

from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf.hkdf import derive_key
from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256


def main():
    """Получает мастер-ключ и два ключа с разным назначением."""
    password = b"ExamplePassword123!"
    salt = generate_random_bytes(16)

    # Уменьшенное число итераций только для учебного примера.
    master_key = pbkdf2_hmac_sha256(
        password, salt, iterations=1000, dklen=32
    )

    # Получение отдельных ключей.
    encryption_key = derive_key(master_key, "encryption", 16)
    authentication_key = derive_key(master_key, "authentication", 32)

    print("Master key length:", len(master_key))
    print("AES key length:", len(encryption_key))
    print("HMAC key length:", len(authentication_key))

    # Проверка разделения контекстов при одинаковой длине.
    other_key = derive_key(master_key, "authentication", 16)
    print("Different contexts:", encryption_key != other_key)


if __name__ == "__main__":
    main()