"""Единый запуск модульных и интеграционных тестов CryptoCore."""

import sys
import unittest
from pathlib import Path


def run_all_tests() -> bool:
    """Находит и запускает все автоматические тесты."""
    tests_dir = Path(__file__).resolve().parent

    loader = unittest.TestLoader()
    suite = loader.discover(
        start_dir=str(tests_dir),
        pattern="test_*.py",
    )

    print(f"Найдено тестов: {suite.countTestCases()}", flush=True)

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    return result.wasSuccessful() and result.testsRun > 0


if __name__ == "__main__":
    sys.exit(0 if run_all_tests() else 1)