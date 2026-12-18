"""Пример шифрования и расшифрования AES-GCM."""

from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.gcm import AuthenticationError, GCM


def main():
    """Демонстрирует шифрование и проверку подлинности."""
    key = generate_random_bytes(16)
    message = b"Hello, CryptoCore!"
    aad = b"Header"

    encrypted = GCM(key).encrypt(message, aad)

    decrypted = GCM(key).decrypt(encrypted, aad)
    print("Decrypted:", decrypted.decode("utf-8"))

    # Проверка с неправильным AAD.
    try:
        GCM(key).decrypt(encrypted, b"Wrong header")
    except AuthenticationError:
        print("Wrong AAD rejected")
    else:
        raise RuntimeError("Wrong AAD accepted")


if __name__ == "__main__":
    main()