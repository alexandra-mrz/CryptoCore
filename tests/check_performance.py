"""Измерение производительности AES и хеш-функций."""

import time

from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.ecb import ecb_encrypt, ecb_decrypt
from cryptocore.modes.cbc import cbc_encrypt, cbc_decrypt
from cryptocore.modes.cfb import cfb_encrypt, cfb_decrypt
from cryptocore.modes.ofb import ofb_encrypt, ofb_decrypt
from cryptocore.modes.ctr import ctr_encrypt, ctr_decrypt
from cryptocore.modes.gcm import GCM
from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256


DATA_SIZE = 1024 * 1024


def measure(name, function, data):
    """Измеряет время и скорость обработки данных."""
    started = time.perf_counter()
    result = function(data)
    elapsed = time.perf_counter() - started

    speed = DATA_SIZE / (1024 * 1024) / elapsed

    print(
        f"{name}: {elapsed:.4f} s, {speed:.3f} MiB/s",
        flush=True,
    )

    return result


def check_aes(data, key):
    """Проверяет скорость шифрования и расшифрования."""
    modes = [
        ("ECB", ecb_encrypt, ecb_decrypt),
        ("CBC", cbc_encrypt, cbc_decrypt),
        ("CFB", cfb_encrypt, cfb_decrypt),
        ("OFB", ofb_encrypt, ofb_decrypt),
        ("CTR", ctr_encrypt, ctr_decrypt),
    ]

    for name, encrypt, decrypt in modes:
        iv = generate_random_bytes(16)
        arguments = (key,) if name == "ECB" else (key, iv)

        encrypted = measure(
            f"{name} encrypt",
            lambda message: encrypt(message, *arguments),
            data,
        )

        decrypted = measure(
            f"{name} decrypt",
            lambda message: decrypt(message, *arguments),
            encrypted,
        )

        if decrypted != data:
            raise AssertionError(f"{name}: incorrect decryption")

    gcm = GCM(key)

    encrypted = measure("GCM encrypt", gcm.encrypt, data)
    decrypted = measure("GCM decrypt", gcm.decrypt, encrypted)

    if decrypted != data:
        raise AssertionError("GCM: incorrect decryption")


def check_hashes(data):
    """Измеряет скорость вычисления хешей."""
    for name, hash_class in (
        ("SHA-256", SHA256),
        ("SHA3-256", SHA3_256),
    ):
        def calculate(message):
            hasher = hash_class()
            hasher.update(message)
            return hasher.digest()

        measure(name, calculate, data)


def main():
    data = bytes(range(256)) * (DATA_SIZE // 256)
    key = generate_random_bytes(16)

    print(f"Data size: {len(data)} bytes")
    print("\nAES performance:")

    check_aes(data, key)

    print("\nHash performance:")

    check_hashes(data)

    print("\nPerformance measurements completed.")


if __name__ == "__main__":
    main()