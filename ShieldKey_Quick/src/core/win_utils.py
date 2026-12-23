import ctypes
import ctypes.wintypes
import os
import struct
import time
import sys
import winreg

from core.logger import get_logger

log = get_logger("win_utils")

RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_REG_NAME = "ShieldKey_Quick"

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

kernel32.GlobalAlloc.argtypes = [ctypes.wintypes.UINT, ctypes.c_size_t]
kernel32.GlobalAlloc.restype = ctypes.wintypes.HGLOBAL
kernel32.GlobalLock.argtypes = [ctypes.wintypes.HGLOBAL]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = [ctypes.wintypes.HGLOBAL]
kernel32.GlobalUnlock.restype = ctypes.wintypes.BOOL
kernel32.GlobalFree.argtypes = [ctypes.wintypes.HGLOBAL]
kernel32.GlobalFree.restype = ctypes.wintypes.HGLOBAL

user32.OpenClipboard.argtypes = [ctypes.wintypes.HWND]
user32.OpenClipboard.restype = ctypes.wintypes.BOOL
user32.EmptyClipboard.argtypes = []
user32.EmptyClipboard.restype = ctypes.wintypes.BOOL
user32.SetClipboardData.argtypes = [ctypes.wintypes.UINT, ctypes.wintypes.HANDLE]
user32.SetClipboardData.restype = ctypes.wintypes.HANDLE
user32.CloseClipboard.argtypes = []
user32.CloseClipboard.restype = ctypes.wintypes.BOOL
user32.RegisterClipboardFormatW.argtypes = [ctypes.wintypes.LPCWSTR]
user32.RegisterClipboardFormatW.restype = ctypes.wintypes.UINT

_CF_EXCLUDE_MONITOR = user32.RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing")
_CF_CAN_HISTORY = user32.RegisterClipboardFormatW("CanIncludeInClipboardHistory")
_CF_CAN_CLOUD = user32.RegisterClipboardFormatW("CanUploadToCloudClipboard")


def _alloc_global_bytes(data: bytes) -> int:
    hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
    if not hmem:
        raise MemoryError("GlobalAlloc failed")
    ptr = kernel32.GlobalLock(hmem)
    if not ptr:
        kernel32.GlobalFree(hmem)
        raise MemoryError("GlobalLock failed")
    try:
        ctypes.memmove(ptr, data, len(data))
    finally:
        kernel32.GlobalUnlock(hmem)
    return hmem


def set_clipboard_secret(text: str) -> bool:
    """Copy OTP secret to Windows clipboard while excluding it from Win+V history and Cloud sync."""
    for _ in range(4):
        if user32.OpenClipboard(None):
            break
        time.sleep(0.02)
    else:
        log.warning("Could not open Windows clipboard")
        return False

    try:
        user32.EmptyClipboard()

        # 1. UTF-16LE null-terminated text
        raw_text = (text + "\x00").encode("utf-16-le")
        h_text = _alloc_global_bytes(raw_text)
        if not user32.SetClipboardData(CF_UNICODETEXT, h_text):
            kernel32.GlobalFree(h_text)
            return False

        # 2. Exclude from Win+V Clipboard History, Cloud Clipboard, and monitors
        zero_dword = struct.pack("<I", 0)
        for fmt in (_CF_EXCLUDE_MONITOR, _CF_CAN_HISTORY, _CF_CAN_CLOUD):
            if fmt:
                h_flag = _alloc_global_bytes(zero_dword)
                if not user32.SetClipboardData(fmt, h_flag):
                    kernel32.GlobalFree(h_flag)

        return True
    except Exception as e:
        log.warning("set_clipboard_secret failed: %s", e)
        return False
    finally:
        user32.CloseClipboard()


# --- SendInput for reliable Ctrl+V and direct Unicode typing ---
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
VK_CONTROL = 0x11
VK_RETURN = 0x0D
VK_V = 0x56


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", ctypes.wintypes.WORD),
        ("wScan", ctypes.wintypes.WORD),
        ("dwFlags", ctypes.wintypes.DWORD),
        ("time", ctypes.wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", ctypes.wintypes.LONG),
        ("dy", ctypes.wintypes.LONG),
        ("mouseData", ctypes.wintypes.DWORD),
        ("dwFlags", ctypes.wintypes.DWORD),
        ("time", ctypes.wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("ki", _KEYBDINPUT), ("mi", _MOUSEINPUT)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", ctypes.wintypes.DWORD), ("union", _INPUT_UNION)]


def send_ctrl_v() -> None:
    """Simulate Ctrl+V keystroke via modern Windows SendInput API."""
    events = (
        (VK_CONTROL, 0),
        (VK_V, 0),
        (VK_V, KEYEVENTF_KEYUP),
        (VK_CONTROL, KEYEVENTF_KEYUP),
    )
    arr = (_INPUT * len(events))()
    for i, (vk, flags) in enumerate(events):
        arr[i].type = INPUT_KEYBOARD
        arr[i].union.ki = _KEYBDINPUT(wVk=vk, wScan=0, dwFlags=flags, time=0, dwExtraInfo=0)
    user32.SendInput(len(events), ctypes.byref(arr), ctypes.sizeof(_INPUT))


def send_unicode_text(text: str, press_enter: bool = True) -> None:
    """Type text directly into the active input field via SendInput (bypasses clipboard completely)."""
    if not text:
        return
    events: list[tuple[int, int, int]] = []
    for ch in text:
        code = ord(ch)
        events.append((0, code, KEYEVENTF_UNICODE))
        events.append((0, code, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
    arr = (_INPUT * len(events))()
    for i, (vk, scan, flags) in enumerate(events):
        arr[i].type = INPUT_KEYBOARD
        arr[i].union.ki = _KEYBDINPUT(wVk=vk, wScan=scan, dwFlags=flags, time=0, dwExtraInfo=0)
    user32.SendInput(len(events), ctypes.byref(arr), ctypes.sizeof(_INPUT))

    if press_enter:
        time.sleep(0.03)
        ret = (_INPUT * 2)()
        ret[0].type = INPUT_KEYBOARD
        ret[0].union.ki = _KEYBDINPUT(wVk=VK_RETURN, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
        ret[1].type = INPUT_KEYBOARD
        ret[1].union.ki = _KEYBDINPUT(wVk=VK_RETURN, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
        user32.SendInput(2, ctypes.byref(ret), ctypes.sizeof(_INPUT))


def is_autostart_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_READ) as key:
            winreg.QueryValueEx(key, APP_REG_NAME)
            return True
    except FileNotFoundError:
        return False
    except Exception as e:
        log.warning("is_autostart_enabled error: %s", e)
        return False


def set_autostart(enabled: bool, script_path: str) -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
            if enabled:
                python_exe = sys.executable
                if python_exe.lower().endswith("python.exe"):
                    pythonw = python_exe[:-10] + "pythonw.exe"
                    if os.path.exists(pythonw):
                        python_exe = pythonw
                cmd = f'"{python_exe}" -I "{os.path.abspath(script_path)}" --silent'
                winreg.SetValueEx(key, APP_REG_NAME, 0, winreg.REG_SZ, cmd)
            else:
                try:
                    winreg.DeleteValue(key, APP_REG_NAME)
                except FileNotFoundError:
                    pass
        return True
    except Exception as e:
        log.error("set_autostart(%s) error: %s", enabled, e)
        return False
