import ctypes
from ctypes import wintypes
import hashlib
import hmac
import os
from pathlib import Path
import time

from cryptocore.mac.hmac import HMAC


MEMORY_LIMIT = 256 * 1024 * 1024


# Структуры Windows для установки ограничения памяти.
class BasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class ExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", BasicLimitInformation),
        ("IoInfo", ctypes.c_ulonglong * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def limit_process_memory():
    """Устанавливает лимит памяти текущего процесса через Windows API."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    kernel32.CreateJobObjectW.argtypes = [
        ctypes.c_void_p, wintypes.LPCWSTR
    ]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE

    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int,
        ctypes.c_void_p, wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    kernel32.AssignProcessToJobObject.argtypes = [
        wintypes.HANDLE, wintypes.HANDLE
    ]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        limits = ExtendedLimitInformation()

        # JOB_OBJECT_LIMIT_PROCESS_MEMORY
        limits.BasicLimitInformation.LimitFlags = 0x100
        limits.ProcessMemoryLimit = MEMORY_LIMIT

        # JobObjectExtendedLimitInformation = 9
        if not kernel32.SetInformationJobObject(
            job, 9, ctypes.byref(limits), ctypes.sizeof(limits)
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        if not kernel32.AssignProcessToJobObject(
            job, kernel32.GetCurrentProcess()
        ):
            raise ctypes.WinError(ctypes.get_last_error())

    except Exception:
        kernel32.CloseHandle(job)
        raise

    return kernel32, job


def check_hmac(path):
    size = path.stat().st_size
    key = bytes.fromhex("00112233445566778899aabbccddeeff")

    actual_hmac = HMAC(key)
    reference_hmac = hmac.new(key, digestmod=hashlib.sha256)

    processed = 0
    last_percent = -1
    started = time.perf_counter()

    print(f"File size: {size} bytes", flush=True)
    print(f"Process memory limit: {MEMORY_LIMIT} bytes", flush=True)

    with path.open("rb") as file:
        while True:
            chunk = file.read(8192)
            if not chunk:
                break

            actual_hmac.update(chunk)
            reference_hmac.update(chunk)
            processed += len(chunk)

            percent = processed * 100 // size
            if percent != last_percent:
                print(
                    f"{percent}% ({processed}/{size} bytes)",
                    flush=True,
                )
                last_percent = percent

    actual = actual_hmac.digest()
    expected = reference_hmac.hexdigest()
    elapsed = time.perf_counter() - started

    print(f"Actual:   {actual}")
    print(f"Expected: {expected}")
    print(f"Time: {elapsed:.1f} seconds")

    if actual != expected:
        raise AssertionError("HMAC mismatch")

    print("HMAC-SHA256 under memory limit: PASS", flush=True)


def main():
    if os.name != "nt":
        raise RuntimeError("This memory-limit check requires Windows.")

    path = Path(__file__).resolve().parents[1] / "hash_large_test.bin"

    if path.stat().st_size <= MEMORY_LIMIT:
        raise ValueError("The file must be larger than the memory limit.")

    kernel32, job = limit_process_memory()

    try:
        check_hmac(path)
    finally:
        kernel32.CloseHandle(job)


if __name__ == "__main__":
    main()