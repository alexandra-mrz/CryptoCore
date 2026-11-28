import hashlib
import time

from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256


def main():
    password = b"performance-test-password"
    salt = bytes(range(16))
    length = 32

    for iterations in (10000, 100000, 1000000):
        print(f"\nIterations: {iterations}", flush=True)
        print("CryptoCore: started", flush=True)

        started = time.perf_counter()
        actual = pbkdf2_hmac_sha256(
            password, salt, iterations, length
        )
        own_time = time.perf_counter() - started

        started = time.perf_counter()
        expected = hashlib.pbkdf2_hmac(
            "sha256", password, salt, iterations, length
        )
        reference_time = time.perf_counter() - started

        print(f"CryptoCore time: {own_time:.3f} seconds", flush=True)
        print(f"hashlib time:   {reference_time:.3f} seconds", flush=True)
        print(f"Derived key: {actual.hex()}", flush=True)

        if actual != expected:
            raise AssertionError("PBKDF2 result mismatch")

        print("Result: PASS", flush=True)

    print("\nAll performance checks passed.", flush=True)


if __name__ == "__main__":
    main()