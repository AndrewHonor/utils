"""Smart Context detection (foreground window/exe) and Auto-Learn key matching."""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import os
import re

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

BROWSER_EXES = {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "waterfox.exe",
    "arc.exe",
}

_BROWSER_SUFFIX_RE = re.compile(
    r"\s*[-—–|]\s*(google chrome|microsoft\s*edge|mozilla firefox|brave|opera|vivaldi|arc).*$",
    re.IGNORECASE,
)

MAX_CONTEXT_ENTRIES = 200


def _get_exe_name_for_pid(pid: int) -> str:
    if pid <= 4:
        return ""
    hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not hproc:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = ctypes.wintypes.DWORD(len(buf))
        if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
            return os.path.basename(buf.value).lower()
        return ""
    finally:
        kernel32.CloseHandle(hproc)


def build_context_key(exe: str, title: str) -> str:
    """Build a stable, normalized context key from executable name and window title."""
    exe_low = (exe or "").strip().lower()
    if not exe_low or exe_low in ("pythonw.exe", "python.exe", "explorer.exe"):
        return ""
    if exe_low in BROWSER_EXES:
        clean = _BROWSER_SUFFIX_RE.sub("", (title or "").strip()).strip().lower()
        clean = re.sub(r"\s+", " ", clean)
        if not clean:
            return ""
        # Keep up to 64 chars so dynamic counters/URLs don't explode keys
        return f"browser:{clean[:64]}"
    return f"app:{exe_low}"


def capture_foreground_context() -> dict:
    """Capture active foreground window title and process name before showing palette."""
    try:
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return {"exe": "", "title": "", "key": ""}

        length = user32.GetWindowTextLengthW(hwnd)
        title = ""
        if length > 0:
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            title = buf.value.strip()

        pid = ctypes.wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        exe = _get_exe_name_for_pid(pid.value)
        key = build_context_key(exe, title)
        return {"exe": exe, "title": title, "key": key}
    except Exception:
        return {"exe": "", "title": "", "key": ""}


def learn_context_association(settings: dict, ctx: dict, account_id: str) -> bool:
    """Remember that account_id was used in ctx; returns True if settings changed."""
    key = (ctx or {}).get("key") or ""
    if not key or not account_id:
        return False
    cmap = settings.get("context_map")
    if not isinstance(cmap, dict):
        cmap = {}
    if cmap.get(key) == account_id:
        return False
    cmap[key] = account_id
    # Trim oldest entries if map grows too large
    while len(cmap) > MAX_CONTEXT_ENTRIES:
        oldest = next(iter(cmap))
        del cmap[oldest]
    settings["context_map"] = cmap
    return True


def find_best_account(accounts: list[dict], ctx: dict, settings: dict) -> dict | None:
    """Return the best matching account for the current foreground context, or None."""
    if not accounts or not ctx:
        return None
    key = ctx.get("key") or ""
    cmap = settings.get("context_map") if isinstance(settings.get("context_map"), dict) else {}

    # 1. Exact Auto-Learn match
    if key and key in cmap:
        target_id = cmap[key]
        for acc in accounts:
            if acc.get("id") == target_id:
                return acc

    # 2. Direct keyword match in window title or executable name
    title_low = (ctx.get("title") or "").lower()
    exe_low = (ctx.get("exe") or "").lower()
    haystack = f"{title_low} {exe_low}".strip()
    if not haystack:
        return None

    best_acc: dict | None = None
    best_len = 0
    for acc in accounts:
        name = str(acc.get("name") or "").strip().lower()
        if len(name) >= 3 and name in haystack and len(name) > best_len:
            best_acc = acc
            best_len = len(name)
    return best_acc
