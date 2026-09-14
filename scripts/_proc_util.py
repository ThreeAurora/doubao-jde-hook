# -*- coding: utf-8 -*-
"""Minimal process helpers that avoid wmic / taskkill path-conversion issues."""
import ctypes
import ctypes.wintypes as w


def iter_processes():
    """Yield (pid, exe_name, command_line) for all processes.

    Uses NtQueryInformationProcess-free approach: CreateToolhelp32Snapshot for
    the exe name, and a best-effort command line read via the PEB is overkill.
    Instead we use the WMI-free 'QueryFullProcessImageNameW' for the exe path and
    fall back to the snapshot name. Command line probing is done through
    GetProcessCommandLine via NtQueryInformationProcess only as a fallback --
    but simplest reliable route on a plain Windows box is to read it from
    PowerShell-free APIs, so we shell out to 'tasklist /v' is not used either.

    Practical approach: use psutil if available, otherwise parse
    'wmic'-free output from CreateToolhelp32Snapshot for names only.
    """
    try:
        import psutil  # type: ignore
    except Exception:
        psutil = None

    if psutil is not None:
        for p in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                cmd = " ".join(p.info.get("cmdline") or [])
            except Exception:
                cmd = ""
            yield p.info["pid"], (p.info.get("name") or ""), cmd
        return

    # Fallback: snapshot names only (no command line).
    TH32CS_SNAPPROCESS = 0x00000002
    MAX_PATH = 260
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", w.DWORD),
            ("cntUsage", w.DWORD),
            ("th32ProcessID", w.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", w.DWORD),
            ("cntThreads", w.DWORD),
            ("th32ParentProcessID", w.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", w.DWORD),
            ("szExeFile", w.WCHAR * MAX_PATH),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.restype = w.HANDLE
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        return
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            yield int(pe.th32ProcessID), pe.szExeFile, ""
            ok = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)


def kill_pid(pid):
    """Terminate a process by pid. Returns True on success."""
    PROCESS_TERMINATE = 0x0001
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h = k32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not h:
        return False
    try:
        return bool(k32.TerminateProcess(h, 1))
    finally:
        k32.CloseHandle(h)
