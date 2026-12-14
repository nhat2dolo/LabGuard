#!/usr/bin/env python3
"""
LabGuardian Real OS Telemetry, Screen Capture & Safe Command Execution
Zero external dependencies — 100% Python 3.14 Standard Library:
- Windows: Win32 ctypes (GetSystemTimes, GlobalMemoryStatusEx, CreateToolhelp32Snapshot,
  GDI StretchBlt/GetDIBits, OpenProcess/TerminateProcess, LockWorkStation, MessageBoxW)
- Linux: /proc/stat, /proc/meminfo, /proc/<pid>/comm, os.kill, shutil.disk_usage
"""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import signal
import struct
import subprocess
import threading
import time
import zlib
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from agent_core import generate_valid_png_frame

IS_WINDOWS = platform.system() == "Windows"

# Critical OS processes that must never be terminated remotely
PROTECTED_PROCESSES: Set[str] = {
    "system",
    "registry",
    "idle",
    "smss",
    "csrss",
    "wininit",
    "winlogon",
    "services",
    "lsass",
    "svchost",
    "explorer",
    "dwm",
    "conhost",
    "fontdrvhost",
    "sihost",
    "ctfmon",
    "init",
    "systemd",
}


def normalize_process_name(name: str) -> str:
    cleaned = name.strip().lower()
    if cleaned.endswith(".exe"):
        cleaned = cleaned[:-4]
    return cleaned


def is_protected_process(name: str, pid: int) -> bool:
    if pid <= 4 or pid == os.getpid():
        return True
    return normalize_process_name(name) in PROTECTED_PROCESSES


if IS_WINDOWS:
    class _FILETIME(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", ctypes.c_uint32),
            ("dwHighDateTime", ctypes.c_uint32),
        ]

    class _MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_uint32),
            ("dwMemoryLoad", ctypes.c_uint32),
            ("ullTotalPhys", ctypes.c_uint64),
            ("ullAvailPhys", ctypes.c_uint64),
            ("ullTotalPageFile", ctypes.c_uint64),
            ("ullAvailPageFile", ctypes.c_uint64),
            ("ullTotalVirtual", ctypes.c_uint64),
            ("ullAvailVirtual", ctypes.c_uint64),
            ("ullAvailExtendedVirtual", ctypes.c_uint64),
        ]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_uint32),
            ("cntUsage", ctypes.c_uint32),
            ("th32ProcessID", ctypes.c_uint32),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", ctypes.c_uint32),
            ("cntThreads", ctypes.c_uint32),
            ("th32ParentProcessID", ctypes.c_uint32),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_uint32),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    class _BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", ctypes.c_uint32),
            ("biWidth", ctypes.c_long),
            ("biHeight", ctypes.c_long),
            ("biPlanes", ctypes.c_uint16),
            ("biBitCount", ctypes.c_uint16),
            ("biCompression", ctypes.c_uint32),
            ("biSizeImage", ctypes.c_uint32),
            ("biXPelsPerMeter", ctypes.c_long),
            ("biYPelsPerMeter", ctypes.c_long),
            ("biClrUsed", ctypes.c_uint32),
            ("biClrImportant", ctypes.c_uint32),
        ]

    class _BITMAPINFO(ctypes.Structure):
        _fields_ = [
            ("bmiHeader", _BITMAPINFOHEADER),
            ("bmiColors", ctypes.c_uint32 * 3),
        ]

    _kernel32 = ctypes.windll.kernel32
    _user32 = ctypes.windll.user32
    _gdi32 = ctypes.windll.gdi32

    _kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    _kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    _kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32FirstW.restype = ctypes.c_int
    _kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32NextW.restype = ctypes.c_int
    _kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    _kernel32.OpenProcess.restype = ctypes.c_void_p
    _kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    _kernel32.TerminateProcess.restype = ctypes.c_int
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    _kernel32.CloseHandle.restype = ctypes.c_int

    _user32.GetDC.argtypes = [ctypes.c_void_p]
    _user32.GetDC.restype = ctypes.c_void_p
    _user32.ReleaseDC.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _user32.ReleaseDC.restype = ctypes.c_int
    _user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    _user32.GetSystemMetrics.restype = ctypes.c_int

    _gdi32.CreateCompatibleDC.argtypes = [ctypes.c_void_p]
    _gdi32.CreateCompatibleDC.restype = ctypes.c_void_p
    _gdi32.CreateCompatibleBitmap.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    _gdi32.CreateCompatibleBitmap.restype = ctypes.c_void_p
    _gdi32.SelectObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _gdi32.SelectObject.restype = ctypes.c_void_p
    _gdi32.SetStretchBltMode.argtypes = [ctypes.c_void_p, ctypes.c_int]
    _gdi32.SetStretchBltMode.restype = ctypes.c_int
    _gdi32.StretchBlt.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ctypes.c_uint32,
    ]
    _gdi32.StretchBlt.restype = ctypes.c_int
    _gdi32.GetDIBits.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.POINTER(_BITMAPINFO), ctypes.c_uint32,
    ]
    _gdi32.GetDIBits.restype = ctypes.c_int
    _gdi32.DeleteObject.argtypes = [ctypes.c_void_p]
    _gdi32.DeleteObject.restype = ctypes.c_int
    _gdi32.DeleteDC.argtypes = [ctypes.c_void_p]
    _gdi32.DeleteDC.restype = ctypes.c_int


def list_running_processes() -> List[Tuple[int, str]]:
    """Returns list of (pid, process_name) using zero external libraries."""
    if IS_WINDOWS:
        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        snapshot = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snapshot or snapshot == INVALID_HANDLE_VALUE:
            return []
        results: List[Tuple[int, str]] = []
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            ok = _kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
            while ok:
                results.append((int(entry.th32ProcessID), str(entry.szExeFile)))
                ok = _kernel32.Process32NextW(snapshot, ctypes.byref(entry))
        finally:
            _kernel32.CloseHandle(snapshot)
        return results

    # Linux /proc fallback
    results = []
    proc_root = Path("/proc")
    if proc_root.exists():
        for entry in proc_root.iterdir():
            if entry.name.isdigit():
                try:
                    comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip()
                    if comm:
                        results.append((int(entry.name), comm))
                except OSError:
                    continue
    return results


class SystemMetricsCollector:
    """Collects real CPU%, RAM%, Disk%, and process count using pure stdlib."""

    def __init__(self, disk_path: Optional[str] = None) -> None:
        if disk_path:
            self.disk_path = disk_path
        elif IS_WINDOWS:
            drive = os.path.splitdrive(os.getcwd())[0] or "C:"
            self.disk_path = drive + "\\"
        else:
            self.disk_path = "/"

        self._prev_cpu_sample = self._read_cpu_raw()
        self._last_sample_time = time.monotonic()

    @staticmethod
    def _read_cpu_raw() -> Tuple[int, int]:
        """Returns (idle_ticks, total_ticks)."""
        if IS_WINDOWS:
            idle = _FILETIME()
            kernel = _FILETIME()
            user = _FILETIME()
            if not _kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
                return (0, 0)
            to_int = lambda ft: (ft.dwHighDateTime << 32) | ft.dwLowDateTime
            idle_val = to_int(idle)
            # On Windows, kernel time includes idle time
            total_val = to_int(kernel) + to_int(user)
            return (idle_val, total_val)

        try:
            first_line = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0]
            parts = [int(x) for x in first_line.split()[1:]]
            idle_val = parts[3] + (parts[4] if len(parts) > 4 else 0)
            total_val = sum(parts)
            return (idle_val, total_val)
        except OSError:
            return (0, 0)

    def read_cpu_percent(self) -> float:
        now = time.monotonic()
        if (now - self._last_sample_time) < 0.05:
            time.sleep(0.06)
        curr_idle, curr_total = self._read_cpu_raw()
        prev_idle, prev_total = self._prev_cpu_sample
        self._prev_cpu_sample = (curr_idle, curr_total)
        self._last_sample_time = time.monotonic()

        delta_total = curr_total - prev_total
        delta_idle = curr_idle - prev_idle
        if delta_total <= 0:
            return 0.0
        busy_pct = (delta_total - delta_idle) * 100.0 / delta_total
        return round(max(0.0, min(100.0, busy_pct)), 1)

    @staticmethod
    def read_ram_percent() -> float:
        if IS_WINDOWS:
            ms = _MEMORYSTATUSEX()
            ms.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if _kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                return float(ms.dwMemoryLoad)
            return 0.0

        try:
            meminfo: Dict[str, int] = {}
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meminfo[k.strip()] = int(v.strip().split()[0])
            total = meminfo.get("MemTotal", 0)
            avail = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
            if total > 0:
                return round((total - avail) * 100.0 / total, 1)
        except OSError:
            pass
        return 0.0

    def read_disk_percent(self) -> float:
        try:
            usage = shutil.disk_usage(self.disk_path)
            if usage.total > 0:
                return round(usage.used * 100.0 / usage.total, 1)
        except OSError:
            pass
        return 0.0

    def collect(self) -> Tuple[Dict[str, float | int], List[Tuple[int, str]]]:
        procs = list_running_processes()
        metrics: Dict[str, float | int] = {
            "cpuPercent": self.read_cpu_percent(),
            "ramPercent": self.read_ram_percent(),
            "diskPercent": self.read_disk_percent(),
            "processCount": len(procs),
        }
        return metrics, procs


class BlacklistProcessMonitor:
    """Stateful monitor that flags newly appeared blacklisted processes without alert spam."""

    def __init__(self) -> None:
        self._active_violations: Set[str] = set()

    def scan(
        self,
        running_processes: Iterable[Tuple[int, str]],
        blacklist: Iterable[str],
    ) -> List[Tuple[str, int]]:
        normalized_blacklist = {
            normalize_process_name(item) for item in blacklist if item and item.strip()
        }
        if not normalized_blacklist:
            self._active_violations.clear()
            return []

        currently_matched: Dict[str, Tuple[str, int]] = {}
        for pid, exe_name in running_processes:
            norm = normalize_process_name(exe_name)
            if norm in normalized_blacklist and norm not in currently_matched:
                currently_matched[norm] = (exe_name, pid)

        new_alerts: List[Tuple[str, int]] = []
        for norm, (exe_name, pid) in currently_matched.items():
            if norm not in self._active_violations:
                new_alerts.append((exe_name, pid))

        self._active_violations = set(currently_matched.keys())
        return new_alerts


def _encode_rgb_png(width: int, height: int, rgb_bytes: bytes) -> bytes:
    """Encodes a packed 24-bit RGB buffer into a valid PNG using stdlib zlib + struct."""
    row_stride = width * 3
    raw_scanlines = bytearray()
    for y in range(height):
        raw_scanlines.append(0)  # Filter type 0 (None)
        start = y * row_stride
        raw_scanlines.extend(rgb_bytes[start : start + row_stride])

    def make_chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_scanlines), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + make_chunk(b"IHDR", ihdr)
        + make_chunk(b"IDAT", idat)
        + make_chunk(b"IEND", b"")
    )


def capture_screen_png(
    max_width: int = 720,
    max_height: int = 405,
    sandbox: bool = False,
    alert_active: bool = False,
) -> bytes:
    """Captures the real desktop screen as PNG via Win32 GDI StretchBlt (or fallback in sandbox/Linux)."""
    if sandbox or not IS_WINDOWS:
        return generate_valid_png_frame(320, 180, alert_active=alert_active)

    try:
        try:
            _user32.SetProcessDPIAware()
        except Exception:
            pass

        src_w = int(_user32.GetSystemMetrics(0))
        src_h = int(_user32.GetSystemMetrics(1))
        if src_w <= 0 or src_h <= 0:
            return generate_valid_png_frame(320, 180, alert_active=alert_active)

        scale = min(max_width / src_w, max_height / src_h, 1.0)
        dst_w = max(64, int(src_w * scale))
        dst_h = max(36, int(src_h * scale))

        hdc_screen = _user32.GetDC(None)
        if not hdc_screen:
            return generate_valid_png_frame(320, 180, alert_active=alert_active)

        hdc_mem = None
        hbmp = None
        old_obj = None
        try:
            hdc_mem = _gdi32.CreateCompatibleDC(hdc_screen)
            hbmp = _gdi32.CreateCompatibleBitmap(hdc_screen, dst_w, dst_h)
            if not hdc_mem or not hbmp:
                return generate_valid_png_frame(320, 180, alert_active=alert_active)

            old_obj = _gdi32.SelectObject(hdc_mem, hbmp)
            HALFTONE = 4
            SRCCOPY = 0x00CC0020
            _gdi32.SetStretchBltMode(hdc_mem, HALFTONE)
            ok_blt = _gdi32.StretchBlt(
                hdc_mem, 0, 0, dst_w, dst_h,
                hdc_screen, 0, 0, src_w, src_h,
                SRCCOPY,
            )
            if not ok_blt:
                return generate_valid_png_frame(320, 180, alert_active=alert_active)

            # 24-bit DIB rows are 4-byte aligned
            padded_stride = ((dst_w * 3 + 3) // 4) * 4
            buf_size = padded_stride * dst_h
            buf = (ctypes.c_ubyte * buf_size)()

            bmi = _BITMAPINFO()
            bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
            bmi.bmiHeader.biWidth = dst_w
            bmi.bmiHeader.biHeight = -dst_h  # Top-down DIB
            bmi.bmiHeader.biPlanes = 1
            bmi.bmiHeader.biBitCount = 24
            bmi.bmiHeader.biCompression = 0  # BI_RGB

            DIB_RGB_COLORS = 0
            lines = _gdi32.GetDIBits(hdc_mem, hbmp, 0, dst_h, ctypes.byref(bmi) if False else buf, ctypes.byref(bmi), DIB_RGB_COLORS)
            if lines != dst_h:
                return generate_valid_png_frame(320, 180, alert_active=alert_active)

            raw_bgr = bytes(buf)
            row_bytes = dst_w * 3
            rgb = bytearray(row_bytes * dst_h)
            for y in range(dst_h):
                src_off = y * padded_stride
                dst_off = y * row_bytes
                row_slice = raw_bgr[src_off : src_off + row_bytes]
                # Swap B and R channels at C speed via slice assignment
                rgb[dst_off : dst_off + row_bytes : 3] = row_slice[2::3]
                rgb[dst_off + 1 : dst_off + row_bytes : 3] = row_slice[1::3]
                rgb[dst_off + 2 : dst_off + row_bytes : 3] = row_slice[0::3]

            return _encode_rgb_png(dst_w, dst_h, bytes(rgb))
        finally:
            if old_obj and hdc_mem:
                _gdi32.SelectObject(hdc_mem, old_obj)
            if hbmp:
                _gdi32.DeleteObject(hbmp)
            if hdc_mem:
                _gdi32.DeleteDC(hdc_mem)
            _user32.ReleaseDC(None, hdc_screen)
    except Exception:
        return generate_valid_png_frame(320, 180, alert_active=alert_active)


def execute_kill_process(
    target_name: str,
    running_processes: Optional[Iterable[Tuple[int, str]]] = None,
    sandbox: bool = False,
) -> Tuple[bool, str]:
    norm_target = normalize_process_name(target_name)
    if not norm_target:
        return (False, "Target process name is empty")

    if norm_target in PROTECTED_PROCESSES:
        return (False, f"Refused to terminate protected OS process '{target_name}'")

    if sandbox:
        return (True, f"Terminated process '{target_name}' in sandbox mode")

    procs = list(running_processes) if running_processes is not None else list_running_processes()
    matched_pids = [
        pid for pid, exe in procs
        if normalize_process_name(exe) == norm_target and not is_protected_process(exe, pid)
    ]

    if not matched_pids:
        return (False, f"No running process matched '{target_name}'")

    terminated: List[int] = []
    if IS_WINDOWS:
        PROCESS_TERMINATE = 0x0001
        for pid in matched_pids:
            handle = _kernel32.OpenProcess(PROCESS_TERMINATE, 0, pid)
            if handle:
                try:
                    if _kernel32.TerminateProcess(handle, 1):
                        terminated.append(pid)
                finally:
                    _kernel32.CloseHandle(handle)
    else:
        for pid in matched_pids:
            try:
                os.kill(pid, signal.SIGTERM)
                terminated.append(pid)
            except OSError:
                continue

    if not terminated:
        return (False, f"Permission denied terminating '{target_name}' (PIDs: {matched_pids})")
    return (True, f"Terminated {len(terminated)} instance(s) of '{target_name}' (PIDs: {terminated})")


def execute_lock_screen(sandbox: bool = False) -> Tuple[bool, str]:
    if sandbox:
        return (True, "Workstation screen locked in sandbox mode")

    if IS_WINDOWS:
        ok = bool(_user32.LockWorkStation())
        return (ok, "Workstation locked via Win32 LockWorkStation" if ok else "LockWorkStation failed")

    try:
        subprocess.Popen(["loginctl", "lock-session"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return (True, "Issued Linux loginctl lock-session")
    except OSError as ex:
        return (False, f"Lock screen unsupported on this Linux environment: {ex}")


def execute_popup_message(title: str, message: str, sandbox: bool = False) -> Tuple[bool, str]:
    clean_title = (title or "LabGuardian - Thong bao phong may").strip()
    clean_msg = (message or "").strip()
    if sandbox:
        return (True, f"Displayed popup alert (sandbox): {clean_msg}")

    if IS_WINDOWS:
        MB_ICONINFORMATION = 0x00000040
        MB_TOPMOST = 0x00040000

        def _show() -> None:
            try:
                _user32.MessageBoxW(None, clean_msg, clean_title, MB_ICONINFORMATION | MB_TOPMOST)
            except Exception:
                pass

        threading.Thread(target=_show, daemon=True).start()
        return (True, f"Displayed popup message: {clean_msg}")

    try:
        subprocess.Popen(["notify-send", clean_title, clean_msg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return (True, f"Sent desktop notification: {clean_msg}")
    except OSError:
        print(f"[POPUP ALERT] {clean_title}: {clean_msg}")
        return (True, f"Logged alert on headless terminal: {clean_msg}")
