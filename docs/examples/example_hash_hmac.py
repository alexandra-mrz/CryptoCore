"""Пример вычисления хешей и проверки HMAC."""

from secrets import compare_digest

from cryptocore.csprng import generate_random_bytes
from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256
from cryptocore.mac.hmac import HMAC


def main():
    """Демонстрирует хеширование и проверку целостности."""
    message = b"Hello, CryptoCore!"

    # Вычисление SHA-256.
    sha256 = SHA256()
    sha256.update(message)
    print("SHA-256:", sha256.digest())

    # Вычисление SHA3-256.
    sha3 = SHA3_256()
    sha3.update(message)
    print("SHA3-256:", sha3.digest())

    # Генерация HMAC.
    key = generate_random_bytes(32)
    mac = HMAC(key)
    mac.update(message)
    tag = mac.digest()

    # Проверка исходного и изменённого сообщения.
    for data in (message, b"Hello, CryptoCore?"):
        check = HMAC(key)
        check.update(data)
        print(data.decode(), "HMAC valid:", compare_digest(tag, check.digest()))


if __name__ == "__main__":
    main()