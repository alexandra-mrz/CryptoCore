import ctypes
import os
import unittest

from cryptocore.modes.gcm import GCM


def load_openssl():
    path = os.environ.get(
        "OPENSSL_LIBCRYPTO",
        r"C:\Program Files\Git\mingw64\bin\libcrypto-3-x64.dll",
    )
    lib = ctypes.CDLL(path)

    pointer = ctypes.c_void_p
    integer = ctypes.c_int
    byte_string = ctypes.c_char_p
    integer_pointer = ctypes.POINTER(integer)

    signatures = {
        "EVP_CIPHER_CTX_new": ([], pointer),
        "EVP_CIPHER_CTX_free": ([pointer], None),
        "EVP_aes_128_gcm": ([], pointer),
        "EVP_CipherInit_ex": (
            [pointer, pointer, pointer, byte_string, byte_string, integer],
            integer,
        ),
        "EVP_CIPHER_CTX_ctrl": (
            [pointer, integer, integer, pointer],
            integer,
        ),
        "EVP_CipherUpdate": (
            [pointer, pointer, integer_pointer, byte_string, integer],
            integer,
        ),
        "EVP_CipherFinal_ex": (
            [pointer, pointer, integer_pointer],
            integer,
        ),
    }

    for name, (arguments, result) in signatures.items():
        function = getattr(lib, name)
        function.argtypes = arguments
        function.restype = result

    return lib


def check_result(result):
    if result != 1:
        raise RuntimeError("OpenSSL EVP operation failed")


def openssl_gcm(lib, key, nonce, data, aad, tag=None):
    """Без tag — шифрование; с tag — расшифрование."""
    encrypting = tag is None
    context = lib.EVP_CIPHER_CTX_new()

    if not context:
        raise RuntimeError("Cannot create OpenSSL context")

    try:
        check_result(lib.EVP_CipherInit_ex(
            context,
            lib.EVP_aes_128_gcm(),
            None,
            None,
            None,
            int(encrypting),
        ))

        # EVP_CTRL_AEAD_SET_IVLEN
        check_result(lib.EVP_CIPHER_CTX_ctrl(
            context, 0x09, len(nonce), None,
        ))

        check_result(lib.EVP_CipherInit_ex(
            context, None, None, key, nonce, int(encrypting),
        ))

        length = ctypes.c_int()

        if aad:
            check_result(lib.EVP_CipherUpdate(
                context, None, ctypes.byref(length), aad, len(aad),
            ))

        output = ctypes.create_string_buffer(len(data) + 16)

        check_result(lib.EVP_CipherUpdate(
            context, output, ctypes.byref(length), data, len(data),
        ))
        written = length.value

        if not encrypting:
            if len(tag) != 16:
                raise ValueError("Expected a 16-byte tag")

            tag_buffer = ctypes.create_string_buffer(tag, 16)

            # EVP_CTRL_AEAD_SET_TAG
            check_result(lib.EVP_CIPHER_CTX_ctrl(
                context, 0x11, 16, tag_buffer,
            ))

        final_result = lib.EVP_CipherFinal_ex(
            context,
            ctypes.byref(output, written),
            ctypes.byref(length),
        )

        if not encrypting and final_result != 1:
            raise ValueError("OpenSSL authentication failed")

        check_result(final_result)
        written += length.value
        result = output.raw[:written]

        if encrypting:
            tag_buffer = ctypes.create_string_buffer(16)

            # EVP_CTRL_AEAD_GET_TAG
            check_result(lib.EVP_CIPHER_CTX_ctrl(
                context, 0x10, 16, tag_buffer,
            ))

            return result, tag_buffer.raw

        # Открытый текст возвращается только после проверки тега.
        return result

    finally:
        lib.EVP_CIPHER_CTX_free(context)


class TestGCMOpenSSL(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = load_openssl()

    def cases(self):
        for nonce_length in (8, 12, 20):
            for message in (b"", b"Hello GCM!", bytes(range(65))):
                for aad in (b"", b"Associated data"):
                    yield bytes(range(nonce_length)), message, aad

    def test_openssl_to_cryptocore(self):
        key = bytes(range(16))

        for nonce, message, aad in self.cases():
            with self.subTest(
                nonce_length=len(nonce),
                message_length=len(message),
                aad_length=len(aad),
            ):
                ciphertext, tag = openssl_gcm(
                    self.lib, key, nonce, message, aad,
                )
                data = nonce + ciphertext + tag

                self.assertEqual(
                    GCM(key, nonce).decrypt(data, aad),
                    message,
                )
                self.assertEqual(
                    GCM(key, nonce).encrypt(message, aad),
                    data,
                )

    def test_cryptocore_to_openssl(self):
        key = bytes(range(16))

        for nonce, message, aad in self.cases():
            with self.subTest(
                nonce_length=len(nonce),
                message_length=len(message),
                aad_length=len(aad),
            ):
                data = GCM(key, nonce).encrypt(message, aad)

                result = openssl_gcm(
                    self.lib,
                    key,
                    nonce,
                    data[len(nonce):-16],
                    aad,
                    tag=data[-16:],
                )
                self.assertEqual(result, message)

    def test_openssl_rejects_invalid_tag(self):
        key = bytes(range(16))
        nonce = bytes(range(12))
        aad = b"Header"

        data = GCM(key, nonce).encrypt(b"Secret message", aad)
        wrong_tag = bytearray(data[-16:])
        wrong_tag[0] ^= 1

        with self.assertRaisesRegex(ValueError, "authentication failed"):
            openssl_gcm(
                self.lib,
                key,
                nonce,
                data[12:-16],
                aad,
                tag=bytes(wrong_tag),
            )


if __name__ == "__main__":
    unittest.main()