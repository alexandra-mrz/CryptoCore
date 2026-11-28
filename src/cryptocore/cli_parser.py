import argparse
import sys

from cryptocore.file_io import read_binary, write_binary
from cryptocore.modes.ecb import ecb_encrypt, ecb_decrypt
from cryptocore.modes.cbc import cbc_encrypt, cbc_decrypt
from cryptocore.modes.cfb import cfb_encrypt, cfb_decrypt
from cryptocore.modes.ofb import ofb_encrypt, ofb_decrypt
from cryptocore.modes.ctr import ctr_encrypt, ctr_decrypt
from cryptocore.csprng import generate_random_bytes
from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256
from secrets import compare_digest
from cryptocore.mac.hmac import HMAC
from cryptocore.modes.gcm import GCM, AuthenticationError
from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256, MAX_KEY_LENGTH


def build_parser():
    parser = argparse.ArgumentParser(
        prog="cryptocore",
        description="Шифрование и расшифрование файлов AES-128.",
        allow_abbrev=False,
    )

    parser.add_argument(
        "--algorithm",
        required=True,
        choices=["aes"],
        help="алгоритм шифрования",
    )

    parser.add_argument(
        "--mode",
        required=True,
        choices=["ecb", "cbc", "cfb", "ofb", "ctr", "gcm"],
        help="режим шифрования",
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--encrypt",
        action="store_true",
        help="зашифровать файл",
    )
    group.add_argument(
        "--decrypt",
        action="store_true",
        help="расшифровать файл",
    )

    parser.add_argument(
        "--key",
        help="ключ AES-128: 32 HEX-символа; при шифровании без ключа он генерируется автоматически",
    )

    parser.add_argument(
        "--iv",
        help=(
            "IV для расшифрования: 32 HEX-символа; "
            "для GCM — nonce в HEX, входной файл без префикса nonce"
        ),
    )

    parser.add_argument(
        "--aad",
        default=None,
        help="дополнительные аутентифицируемые данные в HEX, только для GCM",
    )

    parser.add_argument(
        "--input",
        required=True,
        dest="input_file",
        help="путь к входному файлу",
    )

    parser.add_argument(
        "--output",
        dest="output_file",
        help=(
            "путь к выходному файлу по умолчанию; к входному пути "
            "добавляется .enc при шифровании или .dec при расшифровании"
        ),
    )

    return parser


def parse_key(hex_key):
    if len(hex_key) != 32:
        raise ValueError("Ключ должен содержать ровно 32 HEX-символа.")

    for symbol in hex_key:
        if symbol not in "0123456789abcdefABCDEF":
            raise ValueError(
                "Ключ должен содержать только цифры 0–9 и буквы a–f."
            )

    return bytes.fromhex(hex_key)


def parse_iv(hex_iv):
    if len(hex_iv) != 32:
        raise ValueError("IV должен содержать ровно 32 HEX-символа.")

    for symbol in hex_iv:
        if symbol not in "0123456789abcdefABCDEF":
            raise ValueError(
                "IV должен содержать только цифры 0–9 и буквы a–f."
            )

    return bytes.fromhex(hex_iv)

def parse_hex_data(value, name):
    if len(value) % 2 != 0 or any(
        symbol not in "0123456789abcdefABCDEF"
        for symbol in value
    ):
        raise ValueError(
            f"{name} должен содержать чётное количество HEX-символов."
        )

    return bytes.fromhex(value)

def build_digest_parser():
    parser = argparse.ArgumentParser(
        prog="cryptocore dgst",
        description="Вычисление хеша или HMAC файла.",
        allow_abbrev=False,
    )

    parser.add_argument(
        "--algorithm",
        required=True,
        choices=["sha256", "sha3-256"],
        help="алгоритм хеширования; для HMAC используется sha256",
    )

    parser.add_argument(
        "--input",
        required=True,
        dest="input_file",
        help="путь к входному файлу или - для стандартного ввода",
    )

    parser.add_argument(
        "--hmac",
        action="store_true",
        help="вычислить HMAC-SHA256",
    )

    parser.add_argument(
        "--key",
        help="ключ HMAC: шестнадцатеричная строка произвольной длины",
    )

    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--output",
        dest="output_file",
        help="записать результат в файл вместо стандартного вывода",
    )
    group.add_argument(
        "--verify",
        dest="verify_file",
        help="проверить HMAC по значению из указанного файла",
    )

    return parser

def digest_main(argv):
    parser = build_digest_parser()
    args = parser.parse_args(argv)

    if args.hmac:
        if args.key is None:
            parser.error("--key обязателен при использовании --hmac.")

        if args.algorithm != "sha256":
            parser.error("Для HMAC поддерживается только sha256.")

        if (
            len(args.key) % 2 != 0
            or any(
                symbol not in "0123456789abcdefABCDEF"
                for symbol in args.key
            )
        ):
            parser.error(
                "Ключ HMAC должен содержать чётное количество "
                "шестнадцатеричных символов."
            )

        key = bytes.fromhex(args.key)
        hasher = HMAC(key)

    else:
        if args.key is not None:
            parser.error("--key для команды dgst используется только с --hmac.")

        if args.verify_file is not None:
            parser.error("--verify используется только с --hmac.")

        hash_classes = {
            "sha256": SHA256,
            "sha3-256": SHA3_256,
        }
        hasher = hash_classes[args.algorithm]()

    try:
        if args.input_file == "-":
            while True:
                chunk = sys.stdin.buffer.read(8192)
                if not chunk:
                    break
                hasher.update(chunk)
        else:
            with open(args.input_file, "rb") as input_file:
                while True:
                    chunk = input_file.read(8192)
                    if not chunk:
                        break
                    hasher.update(chunk)

        digest = hasher.digest()

        if args.verify_file is not None:
            with open(
                args.verify_file, "r", encoding="utf-8-sig"
            ) as verify_file:
                fields = verify_file.read().split(maxsplit=1)

            if not fields:
                raise ValueError("Файл с ожидаемым HMAC пуст.")

            expected = fields[0]

            if (
                len(expected) != 64
                or any(
                    symbol not in "0123456789abcdefABCDEF"
                    for symbol in expected
                )
            ):
                raise ValueError(
                    "Ожидаемый HMAC должен содержать 64 HEX-символа."
                )

            if compare_digest(digest, expected.lower()):
                print("[OK] HMAC verification successful")
                return 0

            print(
                "[ERROR] HMAC verification failed",
                file=sys.stderr,
            )
            return 1

        result = f"{digest}  {args.input_file}\n"

        if args.output_file is not None:
            with open(args.output_file, "w", encoding="utf-8") as output_file:
                output_file.write(result)
        else:
            print(result, end="")

    except (OSError, ValueError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1

    return 0

def build_derive_parser():
    parser = argparse.ArgumentParser(
        prog="cryptocore derive",
        description="Получение ключа из пароля с помощью PBKDF2-HMAC-SHA256.",
        allow_abbrev=False,
    )

    parser.add_argument(
        "--algorithm",
        choices=["pbkdf2"],
        default="pbkdf2",
        help="алгоритм получения ключа (по умолчанию: pbkdf2)",
    )

    parser.add_argument(
        "--password",
        required=True,
        help="пароль; специальные символы защищайте кавычками оболочки",
    )

    parser.add_argument(
        "--salt",
        help="salt в HEX; по умолчанию генерируются случайные 16 байт",
    )

    parser.add_argument(
        "--iterations",
        type=int,
        default=100000,
        help="число итераций (по умолчанию: 100000)",
    )

    parser.add_argument(
        "--length",
        type=int,
        default=32,
        help="длина ключа в байтах (по умолчанию: 32)",
    )

    parser.add_argument(
        "--output",
        dest="output_file",
        help="записать ключ в файл как бинарные байты, без salt",
    )

    return parser


def derive_main(argv):
    parser = build_derive_parser()
    args = parser.parse_args(argv)

    try:
        if args.iterations < 1:
            raise ValueError("Число итераций должно быть положительным.")

        if not 1 <= args.length <= MAX_KEY_LENGTH:
            raise ValueError(
                f"Длина ключа должна быть от 1 до {MAX_KEY_LENGTH} байт."
            )

        salt = (
            parse_hex_data(args.salt, "Salt")
            if args.salt is not None
            else generate_random_bytes(16)
        )

    except ValueError as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 2

    except OSError as error:
        print(f"Ошибка генерации salt: {error}", file=sys.stderr)
        return 1

    password = args.password.encode("utf-8")
    args.password = None

    try:
        key = pbkdf2_hmac_sha256(
            password,
            salt,
            args.iterations,
            args.length,
        )
    finally:
        del password

    try:
        if args.output_file is not None:
            write_binary(args.output_file, key)

            # Salt нужен для повторного получения того же ключа.
            print(f"Salt: {salt.hex()}", file=sys.stderr)
        else:
            print(f"{key.hex()} {salt.hex()}")

    except OSError as error:
        print(f"Ошибка записи ключа: {error}", file=sys.stderr)
        return 1

    return 0

def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    if argv and argv[0] == "dgst":
        return digest_main(argv[1:])
    if argv and argv[0] == "derive":
        return derive_main(argv[1:])

    parser = build_parser()
    args = parser.parse_args(argv)
    if args.output_file is None:
        suffix = ".enc" if args.encrypt else ".dec"
        args.output_file = args.input_file + suffix

    try:
        if args.key is None and args.decrypt:
            raise ValueError("--key обязателен при расшифровании.")

        key = parse_key(args.key) if args.key is not None else None

        if args.iv is not None and args.encrypt:
            raise ValueError("--iv нельзя указывать при шифровании.")

        if args.iv is not None and args.mode == "ecb":
            raise ValueError("Режим ECB не использует IV.")

        if args.aad is not None and args.mode != "gcm":
            raise ValueError("--aad используется только с режимом GCM.")

        aad = (
            parse_hex_data(args.aad, "AAD")
            if args.aad is not None
            else b""
        )

        if args.mode == "gcm":
            iv = (
                parse_hex_data(args.iv, "Nonce")
                if args.iv is not None
                else None
            )

            if iv == b"":
                raise ValueError("Nonce не должен быть пустым.")
        else:
            if args.aad is not None and args.mode != "gcm":
                raise ValueError("--aad используется только с режимом GCM.")

            aad = (
                parse_hex_data(args.aad, "AAD")
                if args.aad is not None
                else b""
            )

            if args.mode == "gcm":
                iv = (
                    parse_hex_data(args.iv, "Nonce")
                    if args.iv is not None
                    else None
                )

                if iv == b"":
                    raise ValueError("Nonce не должен быть пустым.")
            else:
                if args.aad is not None and args.mode != "gcm":
                    raise ValueError("--aad используется только с режимом GCM.")

                aad = (
                    parse_hex_data(args.aad, "AAD")
                    if args.aad is not None
                    else b""
                )

                if args.mode == "gcm":
                    iv = (
                        parse_hex_data(args.iv, "Nonce")
                        if args.iv is not None
                        else None
                    )

                    if iv == b"":
                        raise ValueError("Nonce не должен быть пустым.")
                else:
                    iv = parse_iv(args.iv) if args.iv is not None else None
    except ValueError as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 2

    if key is not None:
        repeated_bytes = len(set(key)) == 1
        sequential_bytes = all(
            key[i] == (key[0] + i) % 256
            for i in range(len(key))
        )

        if repeated_bytes or sequential_bytes:
            print(
                "Предупреждение: ключ содержит повторяющиеся "
                "или последовательные байты и выглядит слабым.",
                file=sys.stderr,
            )

    encrypt_functions = {
        "cbc": cbc_encrypt,
        "cfb": cfb_encrypt,
        "ofb": ofb_encrypt,
        "ctr": ctr_encrypt,
    }

    decrypt_functions = {
        "cbc": cbc_decrypt,
        "cfb": cfb_decrypt,
        "ofb": ofb_decrypt,
        "ctr": ctr_decrypt,
    }

    try:
        data = read_binary(args.input_file)

        if key is None:
            key = generate_random_bytes(16)
            print(f"[INFO] Generated random key: {key.hex()}", flush=True)

        if args.mode == "gcm":
            if args.encrypt:
                result = GCM(key).encrypt(data, aad)
            elif iv is None:
                result = GCM(key).decrypt(data, aad)
            else:
                # При явном nonce файл содержит ciphertext || tag.
                result = GCM(key, iv).decrypt(iv + data, aad)

        elif args.mode == "ecb":
            if args.encrypt:
                result = ecb_encrypt(data, key)
            else:
                result = ecb_decrypt(data, key)

        elif args.encrypt:
            iv = generate_random_bytes(16)
            encrypted = encrypt_functions[args.mode](data, key, iv)
            result = iv + encrypted

        else:
            if iv is None:
                if len(data) < 16:
                    raise ValueError(
                        "Файл слишком короткий: отсутствует полный IV "
                        "длиной 16 байт."
                    )

                iv = data[:16]
                data = data[16:]

            result = decrypt_functions[args.mode](data, key, iv)

        write_binary(args.output_file, result)
        if args.mode == "gcm" and args.decrypt:
            print("[SUCCESS] Decryption completed successfully")
    except AuthenticationError as error:
            print(f"[ERROR] {error}", file=sys.stderr)
            return 1
    except (OSError, ValueError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1


    return 0