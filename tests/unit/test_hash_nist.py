import unittest
from pathlib import Path

from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256


VECTORS_DIR = Path(__file__).parent.parent / "vectors"


def read_message_vectors(path):
    """Читает длину, сообщение и ожидаемый хеш из файла NIST."""
    record = {}

    with path.open("r", encoding="ascii") as file:
        for line in file:
            line = line.strip()

            if not line or line.startswith(("#", "[")):
                continue

            name, value = line.split("=", 1)
            record[name.strip()] = value.strip()

            if name.strip() == "MD":
                bit_length = int(record["Len"])

                if bit_length % 8 != 0:
                    raise ValueError(
                        "Ожидались тестовые векторы для байтовых сообщений."
                    )

                # Для пустого сообщения NIST может записывать Msg = 00.
                if bit_length == 0:
                    message = b""
                else:
                    message = bytes.fromhex(record["Msg"])

                if len(message) * 8 != bit_length:
                    raise ValueError(
                        f"Длина сообщения не совпадает с Len в {path.name}."
                    )

                yield message, record["MD"].lower()
                record = {}


class TestHashNIST(unittest.TestCase):
    def check_vectors(self, filename, hash_class):
        count = 0

        for number, (message, expected) in enumerate(
            read_message_vectors(VECTORS_DIR / filename), start=1
        ):
            with self.subTest(file=filename, vector=number):
                hasher = hash_class()
                hasher.update(message)
                self.assertEqual(hasher.digest(), expected)

            count += 1

        self.assertGreater(count, 0, "В файле не найдены тестовые векторы.")

    def test_sha256_short_messages(self):
        self.check_vectors("SHA256ShortMsg.rsp", SHA256)

    def test_sha256_long_messages(self):
        self.check_vectors("SHA256LongMsg.rsp", SHA256)

    def test_sha3_256_short_messages(self):
        self.check_vectors("SHA3_256ShortMsg.rsp", SHA3_256)

    def test_sha3_256_long_messages(self):
        self.check_vectors("SHA3_256LongMsg.rsp", SHA3_256)


if __name__ == "__main__":
    unittest.main()