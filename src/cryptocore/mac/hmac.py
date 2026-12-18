"""HMAC-SHA256 на основе собственной реализации SHA-256."""

from cryptocore.hash.sha256 import SHA256


BLOCK_SIZE = 64


class HMAC:
    """Вычисление HMAC-SHA256 с поддержкой обработки данных по частям."""

    def __init__(self, key: bytes):
        """Подготавливает ключ и начальные состояния внутреннего и внешнего хешей."""
        key = self._process_key(key)

        ipad = bytes(byte ^ 0x36 for byte in key)
        opad = bytes(byte ^ 0x5C for byte in key)

        self.inner = SHA256()
        self.inner.update(ipad)

        self.outer = SHA256()
        self.outer.update(opad)

    def _process_key(self, key: bytes) -> bytes:
        """Приводит ключ к размеру блока SHA-256."""
        if len(key) > BLOCK_SIZE:
            hasher = SHA256()
            hasher.update(key)
            key = bytes.fromhex(hasher.digest())

        return key + b"\x00" * (BLOCK_SIZE - len(key))

    def copy(self):
        """Копирует состояние без повторной обработки ключа."""
        other = object.__new__(HMAC)
        other.inner = self.inner.copy()
        other.outer = self.outer.copy()
        return other

    def update(self, data: bytes) -> None:
        """Передаёт очередную часть сообщения во внутренний хеш."""
        self.inner.update(data)

    def digest(self) -> str:
        """Возвращает HEX-строку, сохраняя состояние."""
        inner_digest = bytes.fromhex(self.inner.digest())

        outer = self.outer.copy()
        outer.update(inner_digest)
        return outer.digest()