"""Реализация SHA3-256 по стандарту FIPS 202."""

MASK = 0xFFFFFFFFFFFFFFFF
BLOCK_SIZE = 136

# Смещения циклических сдвигов. Индекс: x + 5 * y.
ROTATIONS = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)

# Константы 24 раундов Keccak.
ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082,
    0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B,
    0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080,
    0x0000000080000001, 0x8000000080008008,
)


def rotate_left(value: int, shift: int) -> int:
    """Циклический сдвиг 64-битного числа влево."""
    return ((value << shift) | (value >> (64 - shift))) & MASK


class SHA3_256:
    """Реализация SHA3-256 на основе губчатой конструкции Keccak."""

    def __init__(self):
        """Инициализирует состояние Keccak и буфер входных данных."""
        # Состояние: 25 слов по 64 бита, всего 1600 бит.
        self.state = [0] * 25
        self.buffer = b""

    def permute(self) -> None:
        """Выполняет 24 раунда преобразования Keccak."""
        a = self.state

        for constant in ROUND_CONSTANTS:
            # Theta: смешивание столбцов.
            columns = [
                a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]
                for x in range(5)
            ]
            differences = [
                columns[(x - 1) % 5]
                ^ rotate_left(columns[(x + 1) % 5], 1)
                for x in range(5)
            ]

            for y in range(5):
                for x in range(5):
                    a[x + 5 * y] ^= differences[x]

            # Rho и Pi: циклические сдвиги и перестановка слов.
            b = [0] * 25

            for y in range(5):
                for x in range(5):
                    index = x + 5 * y
                    new_x = y
                    new_y = (2 * x + 3 * y) % 5
                    b[new_x + 5 * new_y] = rotate_left(
                        a[index], ROTATIONS[index]
                    )

            # Chi: нелинейное преобразование строк.
            for y in range(5):
                for x in range(5):
                    index = x + 5 * y
                    next_word = b[(x + 1) % 5 + 5 * y]
                    other_word = b[(x + 2) % 5 + 5 * y]

                    a[index] = (
                        b[index] ^ ((~next_word) & other_word)
                    ) & MASK

            # Iota: добавление раундовой константы.
            a[0] ^= constant

    def process_block(self, block: bytes) -> None:
        """Поглощает один блок размером 136 байт."""
        for position in range(0, BLOCK_SIZE, 8):
            word = int.from_bytes(block[position:position + 8], "little")
            self.state[position // 8] ^= word

        self.permute()

    def update(self, data: bytes) -> None:
        """Принимает очередную часть сообщения."""
        position = 0

        if self.buffer:
            needed = BLOCK_SIZE - len(self.buffer)
            self.buffer += data[:needed]
            position = min(needed, len(data))

            if len(self.buffer) < BLOCK_SIZE:
                return

            self.process_block(self.buffer)
            self.buffer = b""

        while position + BLOCK_SIZE <= len(data):
            self.process_block(data[position:position + BLOCK_SIZE])
            position += BLOCK_SIZE

        self.buffer = data[position:]

    def digest(self) -> str:
        """Возвращает хеш в виде шестнадцатеричной строки."""
        final = SHA3_256()
        final.state = self.state.copy()

        # 0x06 включает суффикс SHA-3 и начало дополнения.
        last_block = bytearray(self.buffer)
        last_block.append(0x06)
        last_block.extend(b"\x00" * (BLOCK_SIZE - len(last_block)))

        # Последний бит дополнения.
        last_block[-1] |= 0x80
        final.process_block(bytes(last_block))

        # Для 256-битного результата достаточно первых четырёх слов.
        result = b"".join(
            word.to_bytes(8, "little")
            for word in final.state[:4]
        )
        return result.hex()