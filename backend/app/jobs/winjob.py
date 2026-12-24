"""Windows Job Object that kills a scanner tree when its owner dies (ctypes only, no pywin32).

Every function is total: it never raises, and returns None/False (or does nothing) off Windows or
on any ctypes/Win32 failure, logging one warning per process. A missing job only costs the extra
safety net; `procs.kill_tree` still sweeps the tree.
"""

import ctypes
import logging
import sys
from ctypes import wintypes

log = logging.getLogger("vibescan.winjob")

JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x400
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
PROCESS_SET_QUOTA = 0x0100
PROCESS_TERMINATE = 0x0001

_JOB_WARNED = False


def _warn_once(msg: str) -> None:
    global _JOB_WARNED
    if not _JOB_WARNED:
        _JOB_WARNED = True
        log.warning("%s", msg)


class _BasicLimit(ctypes.Structure):
    _fields_ = (
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    )


class _IoCounters(ctypes.Structure):
    _fields_ = tuple(
        (name, ctypes.c_uint64)
        for name in (
            "ReadOperationCount",
            "WriteOperationCount",
            "OtherOperationCount",
            "ReadTransferCount",
            "WriteTransferCount",
            "OtherTransferCount",
        )
    )


class _ExtendedLimit(ctypes.Structure):
    _fields_ = (
        ("BasicLimitInformation", _BasicLimit),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    )


def _kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.SetInformationJobObject.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    )
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    k32.AssignProcessToJobObject.restype = wintypes.BOOL
    k32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    k32.TerminateJobObject.restype = wintypes.BOOL
    k32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    k32.CloseHandle.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = (wintypes.HANDLE,)
    return k32


def create_job() -> int | None:
    """A kill-on-close job handle, or None (not Windows, or any failure)."""
    if sys.platform != "win32":
        return None
    try:
        k32 = _kernel32()
        job = k32.CreateJobObjectW(None, None)
        if not job:
            _warn_once(
                f"Job Object unavailable: CreateJobObjectW failed ({ctypes.get_last_error()})"
            )
            return None
        info = _ExtendedLimit()
        info.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        )
        ok = k32.SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            code = ctypes.get_last_error()
            k32.CloseHandle(job)
            _warn_once(f"Job Object unavailable: SetInformationJobObject failed ({code})")
            return None
        return int(job)
    except Exception as exc:
        _warn_once(f"Job Object unavailable: {exc}")
        return None


def assign(job: int, pid: int) -> bool:
    """Put the process into the job. False when it could not be assigned."""
    if sys.platform != "win32":
        return False
    try:
        k32 = _kernel32()
        process = k32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid)
        if not process:
            _warn_once(f"Job Object assign failed: OpenProcess failed ({ctypes.get_last_error()})")
            return False
        try:
            if not k32.AssignProcessToJobObject(job, process):
                _warn_once(
                    "Job Object assign failed: AssignProcessToJobObject failed "
                    f"({ctypes.get_last_error()})"
                )
                return False
            return True
        finally:
            k32.CloseHandle(process)
    except Exception as exc:
        _warn_once(f"Job Object assign failed: {exc}")
        return False


def terminate(job: int) -> None:
    if sys.platform != "win32":
        return
    try:
        if not _kernel32().TerminateJobObject(job, 1):
            _warn_once(f"Job Object terminate failed ({ctypes.get_last_error()})")
    except Exception as exc:
        _warn_once(f"Job Object terminate failed: {exc}")


def close(job: int) -> None:
    if sys.platform != "win32":
        return
    try:
        if not _kernel32().CloseHandle(job):
            _warn_once(f"Job Object close failed ({ctypes.get_last_error()})")
    except Exception as exc:
        _warn_once(f"Job Object close failed: {exc}")
