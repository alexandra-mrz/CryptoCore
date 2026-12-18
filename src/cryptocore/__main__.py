"""Точка входа для запуска CryptoCore через python -m cryptocore."""
import sys

from cryptocore.cli_parser import main


if __name__ == "__main__":
    sys.exit(main())