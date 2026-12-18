"""Чтение и запись файлов в бинарном режиме."""


def read_binary(path):
    """Читает файл целиком и возвращает его содержимое в байтах."""
    with open(path, "rb") as file:
        return file.read()


def write_binary(path, data):
    """Записывает байты в файл, заменяя его прежнее содержимое."""
    with open(path, "wb") as file:
        file.write(data)