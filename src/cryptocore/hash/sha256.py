"""Реализация SHA-256 по стандарту FIPS 180-4."""

MASK = 0xFFFFFFFF

# 64 раундовые константы SHA-256.
K = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
)


def rotate_right(value: int, shift: int) -> int:
    """Циклический сдвиг 32-битного числа вправо."""
    return ((value >> shift) | (value << (32 - shift))) & MASK


class SHA256:
    """Реализация SHA-256 с обработкой данных по блокам."""

    def __init__(self):
        """Инициализирует состояние хеша, буфер и счётчик байтов."""
        # Начальные значения хеша.
        self.h = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ]
        self.buffer = b""
        self.total_bytes = 0

    def copy(self):
        """Возвращает независимую копию состояния."""
        other = SHA256()
        other.h = self.h.copy()
        other.buffer = self.buffer
        other.total_bytes = self.total_bytes
        return other

    def process_block(self, block: bytes) -> None:
        """Обрабатывает один блок размером 64 байта."""
        words = [
            int.from_bytes(block[i:i + 4], "big")
            for i in range(0, 64, 4)
        ]

        # Расширяем 16 слов блока до 64 слов.
        for i in range(16, 64):
            x = words[i - 15]
            y = words[i - 2]

            s0 = rotate_right(x, 7) ^ rotate_right(x, 18) ^ (x >> 3)
            s1 = rotate_right(y, 17) ^ rotate_right(y, 19) ^ (y >> 10)

            word = words[i - 16] + s0 + words[i - 7] + s1
            words.append(word & MASK)

        a, b, c, d, e, f, g, h = self.h

        for i in range(64):
            sum1 = (
                rotate_right(e, 6)
                ^ rotate_right(e, 11)
                ^ rotate_right(e, 25)
            )
            choice = (e & f) ^ ((~e) & g)
            temp1 = (h + sum1 + choice + K[i] + words[i]) & MASK

            sum0 = (
                rotate_right(a, 2)
                ^ rotate_right(a, 13)
                ^ rotate_right(a, 22)
            )
            majority = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (sum0 + majority) & MASK

            h = g
            g = f
            f = e
            e = (d + temp1) & MASK
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & MASK

        values = (a, b, c, d, e, f, g, h)
        self.h = [
            (old + new) & MASK
            for old, new in zip(self.h, values)
        ]

    def update(self, data: bytes) -> None:
        """Принимает очередную часть сообщения."""
        self.total_bytes += len(data)
        position = 0

        # Сначала дополняем остаток предыдущего вызова.
        if self.buffer:
            needed = 64 - len(self.buffer)
            self.buffer += data[:needed]
            position = min(needed, len(data))

            if len(self.buffer) < 64:
                return

            self.process_block(self.buffer)
            self.buffer = b""

        # Обрабатываем полные блоки без накопления всего сообщения.
        while position + 64 <= len(data):
            self.process_block(data[position:position + 64])
            position += 64

        self.buffer = data[position:]

    def padding(self) -> bytes:
        """Возвращает дополнение с длиной исходного сообщения в битах."""
        bit_length = self.total_bytes * 8
        zero_count = (56 - (self.total_bytes + 1) % 64) % 64

        return (
            b"\x80"
            + b"\x00" * zero_count
            + bit_length.to_bytes(8, "big")
        )

    def digest(self) -> str:
        """Возвращает хеш в виде шестнадцатеричной строки."""
        # Завершаем вычисление на копии, сохраняя исходное состояние.
        final = SHA256()
        final.h = self.h.copy()

        last_blocks = self.buffer + self.padding()

        for position in range(0, len(last_blocks), 64):
            final.process_block(last_blocks[position:position + 64])

        return "".join(f"{value:08x}" for value in final.h)