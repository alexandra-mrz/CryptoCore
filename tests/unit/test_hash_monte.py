import unittest
from pathlib import Path

from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256


VECTORS_DIR = Path(__file__).parent.parent / "vectors"


def read_monte_vectors(path):
    """Читает начальное значение и контрольные хеши NIST."""
    seed = None
    checkpoints = []
    count = None

    with path.open("r", encoding="ascii") as file:
        for line in file:
            line = line.strip()

            if not line or line.startswith(("#", "[")):
                continue

            name, value = line.split("=", 1)
            name = name.strip()
            value = value.strip()

            if name == "Seed":
                seed = bytes.fromhex(value)
            elif name == "COUNT":
                count = int(value)
            elif name == "MD":
                checkpoints.append((count, value.lower()))

    if seed is None or len(seed) != 32:
        raise ValueError("Начальное значение должно содержать 32 байта.")

    if [count for count, _ in checkpoints] != list(range(100)):
        raise ValueError("Ожидались контрольные точки COUNT от 0 до 99.")

    return seed, checkpoints


class TestHashMonteCarlo(unittest.TestCase):
    def test_sha256_monte(self):
        seed, checkpoints = read_monte_vectors(
            VECTORS_DIR / "SHA256Monte.rsp"
        )

        for count, expected in checkpoints:
            first = second = third = seed

            for _ in range(1000):
                hasher = SHA256()
                hasher.update(first + second + third)
                result = bytes.fromhex(hasher.digest())

                first, second, third = second, third, result

            self.assertEqual(
                third.hex(),
                expected,
                f"SHA-256: несовпадение в COUNT = {count}",
            )
            seed = third

    def test_sha3_256_monte(self):
        seed, checkpoints = read_monte_vectors(
            VECTORS_DIR / "SHA3_256Monte.rsp"
        )

        for count, expected in checkpoints:
            for _ in range(1000):
                hasher = SHA3_256()
                hasher.update(seed)
                seed = bytes.fromhex(hasher.digest())

            self.assertEqual(
                seed.hex(),
                expected,
                f"SHA3-256: несовпадение в COUNT = {count}",
            )


if __name__ == "__main__":
    unittest.main()