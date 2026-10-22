import hashlib
import time
from pathlib import Path

from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256


def check_hash(path, hash_class, reference_class):
    size = path.stat().st_size
    hasher = hash_class()
    reference = reference_class()
    processed = 0
    last_percent = -1
    started = time.perf_counter()

    print(f"\n{hash_class.__name__}: started", flush=True)

    with path.open("rb") as file:
        while True:
            chunk = file.read(8192)
            if not chunk:
                break

            hasher.update(chunk)
            reference.update(chunk)
            processed += len(chunk)

            percent = processed * 100 // size
            if percent != last_percent:
                print(f"{percent}% ({processed}/{size} bytes)", flush=True)
                last_percent = percent

    actual = hasher.digest()
    expected = reference.hexdigest()
    elapsed = time.perf_counter() - started

    print(f"Actual:   {actual}")
    print(f"Expected: {expected}")
    print(f"Time: {elapsed:.1f} seconds")

    if actual != expected:
        raise AssertionError(f"{hash_class.__name__}: hash mismatch")

    print(f"{hash_class.__name__}: PASS", flush=True)


def main():
    path = Path(__file__).resolve().parents[1] / "hash_large_test.bin"

    if path.stat().st_size <= 1024 ** 3:
        raise ValueError("The test file must be larger than 1 GiB.")

    check_hash(path, SHA256, hashlib.sha256)
    check_hash(path, SHA3_256, hashlib.sha3_256)

    print("\nBoth large-file checks passed.")


if __name__ == "__main__":
    main()