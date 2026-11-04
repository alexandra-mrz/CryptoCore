"""HMAC-SHA256 на основе собственной реализации SHA-256."""

from cryptocore.hash.sha256 import SHA256


BLOCK_SIZE = 64


class HMAC:
    def __init__(self, key: bytes):
        key = self._process_key(key)

        ipad = bytes(byte ^ 0x36 for byte in key)
        self.opad = bytes(byte ^ 0x5C for byte in key)

        self.inner = SHA256()
        self.inner.update(ipad)

    def _process_key(self, key: bytes) -> bytes:
        """Приводит ключ к размеру блока SHA-256."""
        if len(key) > BLOCK_SIZE:
            hasher = SHA256()
            hasher.update(key)
            key = bytes.fromhex(hasher.digest())

        return key + b"\x00" * (BLOCK_SIZE - len(key))

    def update(self, data: bytes) -> None:
        """Передаёт очередную часть сообщения во внутренний хеш."""
        self.inner.update(data)

    def digest(self) -> str:
        """Возвращает HMAC в виде шестнадцатеричной строки."""
        inner_digest = bytes.fromhex(self.inner.digest())

        outer = SHA256()
        outer.update(self.opad)
        outer.update(inner_digest)

        return outer.digest()