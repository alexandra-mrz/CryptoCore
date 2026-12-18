import unittest
from pathlib import Path

from cryptocore.modes.gcm import GCM, AuthenticationError


VECTORS_DIR = Path(__file__).parent.parent / "vectors"


def read_vectors(filename):
    """Читаем параметры секций и отдельные тестовые случаи."""
    parameters = {}
    case = {}

    with (VECTORS_DIR / filename).open(encoding="ascii") as file:
        for raw_line in file:
            line = raw_line.strip()

            if not line:
                if case:
                    yield parameters.copy(), case
                    case = {}
                continue

            if line.startswith("#"):
                continue

            if line.startswith("["):
                name, value = line[1:-1].split("=", 1)
                parameters[name.strip()] = int(value.strip())
            elif line == "FAIL":
                case["FAIL"] = True
            else:
                name, value = line.split("=", 1)
                case[name.strip()] = value.strip()

    if case:
        yield parameters.copy(), case


class TestGCMNIST(unittest.TestCase):
    def test_encrypt_vectors(self):
        checked = 0

        for parameters, case in read_vectors("gcmEncryptExtIV128.rsp"):
            # По заданию поддерживаем AES-128 и полный 128-битный тег.
            if parameters["Keylen"] != 128 or parameters["Taglen"] != 128:
                continue

            with self.subTest(parameters=parameters, count=case["Count"]):
                key = bytes.fromhex(case["Key"])
                nonce = bytes.fromhex(case["IV"])
                plaintext = bytes.fromhex(case["PT"])
                aad = bytes.fromhex(case["AAD"])
                ciphertext = bytes.fromhex(case["CT"])
                tag = bytes.fromhex(case["Tag"])

                actual = GCM(key, nonce).encrypt(plaintext, aad)

                self.assertEqual(actual, nonce + ciphertext + tag)
                checked += 1

        self.assertGreater(checked, 0, "Не найдено подходящих векторов")
        print(f"\nNIST GCM encryption: {checked} vectors passed")

    def test_decrypt_vectors(self):
        successful = 0
        rejected = 0

        for parameters, case in read_vectors("gcmDecrypt128.rsp"):
            if parameters["Keylen"] != 128 or parameters["Taglen"] != 128:
                continue

            with self.subTest(parameters=parameters, count=case["Count"]):
                key = bytes.fromhex(case["Key"])
                nonce = bytes.fromhex(case["IV"])
                aad = bytes.fromhex(case["AAD"])
                ciphertext = bytes.fromhex(case["CT"])
                tag = bytes.fromhex(case["Tag"])
                data = nonce + ciphertext + tag

                if case.get("FAIL"):
                    with self.assertRaises(AuthenticationError):
                        GCM(key, nonce).decrypt(data, aad)
                    rejected += 1
                else:
                    expected = bytes.fromhex(case["PT"])
                    actual = GCM(key, nonce).decrypt(data, aad)

                    self.assertEqual(actual, expected)
                    successful += 1

        self.assertGreater(successful, 0, "Нет успешных случаев")
        self.assertGreater(rejected, 0, "Нет случаев отказа")
        print(
            f"\nNIST GCM decryption: {successful} valid vectors passed, "
            f"{rejected} invalid vectors rejected"
        )


if __name__ == "__main__":
    unittest.main()