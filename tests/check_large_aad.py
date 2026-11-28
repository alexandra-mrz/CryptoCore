import os
import time

from Crypto.Cipher import AES

from check_large_hmac import MEMORY_LIMIT, limit_process_memory
from cryptocore.modes.gcm import GCM


AAD_SIZE = MEMORY_LIMIT + 1024 * 1024
CHUNK = bytes(range(256)) * 32  # 8192 байта


def aad_chunks(reference=None):
    processed = 0
    last_percent = -1

    while processed < AAD_SIZE:
        size = min(len(CHUNK), AAD_SIZE - processed)
        chunk = CHUNK[:size]

        if reference is not None:
            reference.update(chunk)

        yield chunk

        processed += size
        percent = processed * 100 // AAD_SIZE

        if percent // 10 != last_percent:
            print(f"{percent}% ({processed}/{AAD_SIZE} bytes)", flush=True)
            last_percent = percent // 10


def check_large_aad():
    key = bytes(range(16))
    nonce = bytes(range(12))
    message = b"Message with large AAD"

    print(f"AAD size: {AAD_SIZE} bytes", flush=True)
    print(f"Process memory limit: {MEMORY_LIMIT} bytes", flush=True)

    reference = AES.new(
        key,
        AES.MODE_GCM,
        nonce=nonce,
        mac_len=16,
    )

    started = time.perf_counter()

    print("Encryption: started", flush=True)

    # Один поток передаём нашей реализации и эталонной библиотеке.
    actual = GCM(key, nonce).encrypt(
        message,
        aad_chunks(reference),
    )

    ciphertext, tag = reference.encrypt_and_digest(message)
    expected = nonce + ciphertext + tag

    print(f"Actual tag:   {actual[-16:].hex()}")
    print(f"Expected tag: {tag.hex()}")

    if actual != expected:
        raise AssertionError("GCM output mismatch")

    print("Encryption: PASS", flush=True)
    print("Decryption: started", flush=True)

    # Создаём новый генератор: предыдущий уже исчерпан.
    decrypted = GCM(key).decrypt(actual, aad_chunks())

    if decrypted != message:
        raise AssertionError("Decrypted message mismatch")

    print("Decryption: PASS", flush=True)
    print(f"Time: {time.perf_counter() - started:.1f} seconds")
    print("Large AAD under memory limit: PASS", flush=True)


def main():
    if os.name != "nt":
        raise RuntimeError("This memory-limit check requires Windows.")

    if AAD_SIZE <= MEMORY_LIMIT:
        raise ValueError("AAD must be larger than the memory limit.")

    kernel32, job = limit_process_memory()

    try:
        check_large_aad()
    finally:
        kernel32.CloseHandle(job)


if __name__ == "__main__":
    main()