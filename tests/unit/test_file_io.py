"""Модульные тесты файлового ввода-вывода."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptocore.file_io import read_binary, write_binary


class TestFileIO(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.folder = Path(self.temp_dir.name)
        self.file = self.folder / "test.bin"

    def test_read_binary(self):
        data = bytes(range(256))
        self.file.write_bytes(data)

        self.assertEqual(read_binary(self.file), data)

    def test_write_binary(self):
        data = bytes(range(256))
        write_binary(self.file, data)

        self.assertEqual(self.file.read_bytes(), data)

    def test_empty_file(self):
        write_binary(self.file, b"")

        self.assertEqual(read_binary(self.file), b"")

    def test_overwrite_file(self):
        write_binary(self.file, b"Original content")
        write_binary(self.file, b"New")

        self.assertEqual(self.file.read_bytes(), b"New")

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            read_binary(self.file)

    def test_missing_directory(self):
        path = self.folder / "missing" / "test.bin"

        with self.assertRaises(FileNotFoundError):
            write_binary(path, b"data")

    def test_read_permission_error(self):
        with patch("builtins.open", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                read_binary(self.file)

    def test_write_permission_error(self):
        with patch("builtins.open", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                write_binary(self.file, b"data")


if __name__ == "__main__":
    unittest.main()