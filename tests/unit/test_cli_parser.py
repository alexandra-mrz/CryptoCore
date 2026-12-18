"""Прямые проверки разбора аргументов и обработчиков команд."""

import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from cryptocore import cli_parser as cli


class TestCLIParser(unittest.TestCase):
    def test_aes_parser(self):
        args = cli.build_parser().parse_args([
            "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--input", "a",
        ])
        self.assertTrue(args.encrypt)
        self.assertEqual(args.mode, "gcm")

    def test_digest_parser(self):
        args = cli.build_digest_parser().parse_args([
            "--algorithm", "sha256", "--input", "-",
        ])
        self.assertEqual(args.input_file, "-")

    def test_derive_defaults(self):
        args = cli.build_derive_parser().parse_args(["--password", "test"])
        self.assertEqual(args.algorithm, "pbkdf2")
        self.assertEqual((args.iterations, args.length), (100000, 32))

    def test_key_and_iv(self):
        for parse in (cli.parse_key, cli.parse_iv):
            with self.subTest(function=parse.__name__):
                self.assertEqual(parse("AB" * 16), bytes([171]) * 16)
                for invalid in ("00", "zz" * 16):
                    with self.assertRaises(ValueError):
                        parse(invalid)

    def test_hex_data(self):
        self.assertEqual(cli.parse_hex_data("fF00", "AAD"), bytes([255, 0]))
        for invalid in ("0", "gg"):
            with self.assertRaises(ValueError):
                cli.parse_hex_data(invalid, "AAD")

    def test_digest_main(self):
        output = io.StringIO()
        with patch("sys.stdin", buffer=io.BytesIO(b"abc")), redirect_stdout(output):
            code = cli.digest_main(["--algorithm", "sha256", "--input", "-"])
        self.assertEqual(code, 0)
        self.assertEqual(output.getvalue().split()[0],
                         "ba7816bf8f01cfea414140de5dae2223"
                         "b00361a396177a9cb410ff61f20015ad")

    def test_derive_main(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = cli.derive_main([
                "--password", "password", "--salt", "73616c74", "--iterations", "2",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(output.getvalue().split(), [
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
            "73616c74",
        ])

    def test_main_dispatch(self):
        with patch.object(cli, "digest_main", return_value=1) as digest:
            self.assertEqual(cli.main(["dgst", "--input", "-"]), 1)
            digest.assert_called_once_with(["--input", "-"])
