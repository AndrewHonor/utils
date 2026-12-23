"""App-Bound Encryption Vault Service (SYSTEM) + Named Pipe client for ShieldKey_Quick.

When installed via installer_gui.py into C:\\Program Files\\ShieldKey_Quick, this module runs
as a Windows Service under LocalSystem (SYSTEM). It holds a machine-protected AES-256-GCM key
in C:\\ProgramData\\ShieldKey_Quick\\vault.key (ACL restricted to SYSTEM only) and exposes a
local Named Pipe (\\\\.\\pipe\\ShieldKey_Quick_Vault).

Every incoming pipe connection is verified via Win32 API:
  1. GetNamedPipeClientProcessId -> client PID
  2. QueryFullProcessImageNameW  -> must be runtime\\pythonw.exe (or python.exe) inside Program Files
  3. Process command line        -> must execute src\\main.py inside Program Files (blocks -c / arbitrary scripts)

Unprivileged malware running under the user account cannot read vault.key and cannot spoof
the protected Program Files executable path or command line.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import json
import os
import secrets
import struct
import subprocess
import sys
import threading

_SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.vault_client import (  # noqa: F401
    MAX_MSG_BYTES,
    PIPE_NAME,
    PROGRAM_DATA_DIR,
    SERVICE_NAME,
    VAULT_AAD,
    VAULT_KEY_FILE,
    is_vault_service_available,
    vault_decrypt,
    vault_encrypt,
)

# Win32 constants
PIPE_ACCESS_DUPLEX = 0x00000003
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
PIPE_UNLIMITED_INSTANCES = 255
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_PIPE_CONNECTED = 535
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
CRYPTPROTECT_LOCAL_MACHINE = 0x04

# SCM constants
SERVICE_WIN32_OWN_PROCESS = 0x00000010
SERVICE_START_PENDING = 0x00000002
SERVICE_STOP_PENDING = 0x00000003
SERVICE_RUNNING = 0x00000004
SERVICE_STOPPED = 0x00000001
SERVICE_ACCEPT_STOP = 0x00000001
SERVICE_ACCEPT_SHUTDOWN = 0x00000004
SERVICE_CONTROL_STOP = 0x00000001
SERVICE_CONTROL_SHUTDOWN = 0x00000005

kernel32 = ctypes.windll.kernel32
advapi32 = ctypes.windll.advapi32
crypt32 = ctypes.windll.crypt32

kernel32.CreateNamedPipeW.restype = ctypes.c_void_p
kernel32.OpenProcess.restype = ctypes.c_void_p
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
kernel32.GetProcessTimes.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.wintypes.FILETIME),
    ctypes.POINTER(ctypes.wintypes.FILETIME),
    ctypes.POINTER(ctypes.wintypes.FILETIME),
    ctypes.POINTER(ctypes.wintypes.FILETIME),
]
kernel32.ConnectNamedPipe.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
kernel32.DisconnectNamedPipe.argtypes = [ctypes.c_void_p]
kernel32.FlushFileBuffers.argtypes = [ctypes.c_void_p]
kernel32.GetNamedPipeClientProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.wintypes.ULONG)]
kernel32.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.wintypes.DWORD, ctypes.POINTER(ctypes.wintypes.DWORD), ctypes.c_void_p]
kernel32.WriteFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.wintypes.DWORD, ctypes.POINTER(ctypes.wintypes.DWORD), ctypes.c_void_p]
kernel32.LocalFree.argtypes = [ctypes.c_void_p]


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.wintypes.BOOL),
    ]


def _dpapi_machine_encrypt(raw: bytes) -> bytes:
    blob_in = DATA_BLOB(len(raw), ctypes.create_string_buffer(raw, len(raw)))
    blob_out = DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(blob_in), None, None, None, None, CRYPTPROTECT_LOCAL_MACHINE, ctypes.byref(blob_out)
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_machine_decrypt(enc: bytes) -> bytes:
    blob_in = DATA_BLOB(len(enc), ctypes.create_string_buffer(enc, len(enc)))
    blob_out = DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _load_or_create_vault_key() -> bytes:
    os.makedirs(PROGRAM_DATA_DIR, exist_ok=True)
    if os.path.isfile(VAULT_KEY_FILE):
        with open(VAULT_KEY_FILE, "rb") as f:
            return _dpapi_machine_decrypt(f.read())
    key = secrets.token_bytes(32)
    enc = _dpapi_machine_encrypt(key)
    tmp = VAULT_KEY_FILE + ".tmp"
    with open(tmp, "wb") as f:
        f.write(enc)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, VAULT_KEY_FILE)
    return key


def _get_allowed_install_root() -> str:
    """Return the normalized install root (parent of src/)."""
    src_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.normcase(os.path.abspath(os.path.dirname(src_dir)))


def _get_process_image_path(pid: int) -> str | None:
    hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not hproc:
        return None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = ctypes.wintypes.DWORD(len(buf))
        if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
            return os.path.normcase(os.path.abspath(buf.value))
        return None
    finally:
        kernel32.CloseHandle(hproc)


def _read_cmdline_from_peb(pid: int) -> str | None:
    """Fast (~0.2ms) Win32 PEB command-line read via NtQueryInformationProcess + ReadProcessMemory."""
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        return None
    hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
    if not hproc:
        return None
    try:
        ntdll = ctypes.windll.ntdll

        class _PBI(ctypes.Structure):
            _fields_ = [
                ("Reserved1", ctypes.c_void_p),
                ("PebBaseAddress", ctypes.c_void_p),
                ("Reserved2", ctypes.c_void_p * 2),
                ("UniqueProcessId", ctypes.c_void_p),
                ("Reserved3", ctypes.c_void_p),
            ]

        class _UNICODE_STRING(ctypes.Structure):
            _fields_ = [
                ("Length", ctypes.c_ushort),
                ("MaximumLength", ctypes.c_ushort),
                ("Buffer", ctypes.c_void_p),
            ]

        pbi = _PBI()
        ret_len = ctypes.wintypes.ULONG()
        status = ntdll.NtQueryInformationProcess(hproc, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret_len))
        if status != 0 or not pbi.PebBaseAddress:
            return None

        # On x64 Windows: PEB + 0x20 -> RTL_USER_PROCESS_PARAMETERS*; + 0x70 -> CommandLine (UNICODE_STRING)
        params_ptr = ctypes.c_void_p()
        read = ctypes.c_size_t()
        if not kernel32.ReadProcessMemory(
            hproc, ctypes.c_void_p(pbi.PebBaseAddress + 0x20), ctypes.byref(params_ptr), 8, ctypes.byref(read)
        ) or not params_ptr.value:
            return None

        cmd_us = _UNICODE_STRING()
        if not kernel32.ReadProcessMemory(
            hproc, ctypes.c_void_p(params_ptr.value + 0x70), ctypes.byref(cmd_us), ctypes.sizeof(cmd_us), ctypes.byref(read)
        ) or not cmd_us.Buffer or cmd_us.Length == 0 or cmd_us.Length > 32768:
            return None

        buf = ctypes.create_string_buffer(cmd_us.Length)
        if not kernel32.ReadProcessMemory(hproc, ctypes.c_void_p(cmd_us.Buffer), buf, cmd_us.Length, ctypes.byref(read)):
            return None
        return buf.raw[: read.value].decode("utf-16-le", errors="ignore").strip("\x00").strip()
    except Exception:
        return None
    finally:
        kernel32.CloseHandle(hproc)


def _get_process_cmdline(pid: int) -> str | None:
    fast = _read_cmdline_from_peb(pid)
    if fast:
        return fast
    try:
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-Command",
                f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}').CommandLine",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            creationflags=0x08000000,
        )
        if res.returncode == 0:
            return (res.stdout or "").strip()
    except Exception:
        pass
    return None


def _split_win32_cmdline(cmdline: str) -> list[str]:
    shell32 = ctypes.windll.shell32
    shell32.CommandLineToArgvW.argtypes = [ctypes.wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(ctypes.wintypes.LPWSTR)
    argc = ctypes.c_int()
    argv_ptr = shell32.CommandLineToArgvW(cmdline, ctypes.byref(argc))
    if not argv_ptr:
        return []
    try:
        return [argv_ptr[i] for i in range(argc.value)]
    finally:
        kernel32.LocalFree(argv_ptr)


_VERIFIED_PIDS: dict[int, int] = {}  # pid -> creation_filetime (100ns ticks)


def _get_process_create_time(pid: int) -> int:
    hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not hproc:
        return 0
    try:
        ct, et, kt, ut = (ctypes.wintypes.FILETIME() for _ in range(4))
        if kernel32.GetProcessTimes(hproc, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
            return (ct.dwHighDateTime << 32) | ct.dwLowDateTime
        return 0
    finally:
        kernel32.CloseHandle(hproc)


def verify_client_process(pid: int, install_root: str | None = None) -> bool:
    """Verify that the connecting PID is ShieldKey_Quick running in isolated mode (-I) from install root."""
    if pid <= 4:
        return False
    ctime = _get_process_create_time(pid)
    if ctime and _VERIFIED_PIDS.get(pid) == ctime:
        return True

    root = os.path.normcase(os.path.abspath(install_root or _get_allowed_install_root()))
    img = _get_process_image_path(pid)
    if not img:
        return False

    allowed_exes = {
        os.path.normcase(os.path.join(root, "runtime", "pythonw.exe")),
        os.path.normcase(os.path.join(root, "runtime", "python.exe")),
    }
    if img not in allowed_exes:
        return False

    cmdline = _get_process_cmdline(pid)
    if not cmdline:
        return False
    argv = _split_win32_cmdline(cmdline)
    # Require strict isolated mode: <pythonw.exe> -I <install_root>\src\main.py [--silent]
    if len(argv) < 3 or argv[1] != "-I":
        return False
    expected_main = os.path.normcase(os.path.abspath(os.path.join(root, "src", "main.py")))
    if os.path.normcase(os.path.abspath(argv[2])) != expected_main:
        return False
    allowed_extra_flags = {"--silent"}
    if any(arg not in allowed_extra_flags for arg in argv[3:]):
        return False
    if ctime:
        _VERIFIED_PIDS[pid] = ctime
    return True


def _make_pipe_security_attributes() -> tuple[SECURITY_ATTRIBUTES, ctypes.c_void_p]:
    """Allow local authenticated users to connect to the pipe; SYSTEM has full control."""
    # SDDL: D:(A;;GA;;;SY)(A;;GRGW;;;AU) -> SYSTEM Full, Authenticated Users Read/Write
    sddl = "D:(A;;GA;;;SY)(A;;GRGW;;;AU)"
    sd = ctypes.c_void_p()
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.wintypes.LPCWSTR,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.wintypes.BOOL
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None):
        raise ctypes.WinError()
    sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd, False)
    return sa, sd


def _pipe_read_exact(handle, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = ctypes.create_string_buffer(n - len(buf))
        read = ctypes.wintypes.DWORD(0)
        ok = kernel32.ReadFile(handle, chunk, n - len(buf), ctypes.byref(read), None)
        if not ok or read.value == 0:
            raise EOFError("Pipe closed")
        buf.extend(chunk.raw[: read.value])
    return bytes(buf)


def _pipe_write_all(handle, data: bytes) -> None:
    written = ctypes.wintypes.DWORD(0)
    ok = kernel32.WriteFile(handle, data, len(data), ctypes.byref(written), None)
    if not ok or written.value != len(data):
        raise OSError("Pipe write failed")


def _handle_client(handle, key: bytes, install_root: str) -> None:
    try:
        pid = ctypes.wintypes.ULONG(0)
        if not kernel32.GetNamedPipeClientProcessId(handle, ctypes.byref(pid)):
            return
        if not verify_client_process(pid.value, install_root):
            resp = json.dumps({"ok": False, "error": "unauthorized"}).encode("utf-8")
            _pipe_write_all(handle, struct.pack("<I", len(resp)) + resp)
            return

        hdr = _pipe_read_exact(handle, 4)
        (length,) = struct.unpack("<I", hdr)
        if length == 0 or length > MAX_MSG_BYTES:
            return
        req = json.loads(_pipe_read_exact(handle, length).decode("utf-8"))
        op = req.get("op")
        raw_b64 = req.get("data", "")

        if op == "ping":
            resp_obj = {"ok": True, "service": SERVICE_NAME}
        elif op == "encrypt":
            plaintext = base64.b64decode(raw_b64)
            nonce = secrets.token_bytes(12)
            ct = AESGCM(key).encrypt(nonce, plaintext, VAULT_AAD)
            resp_obj = {"ok": True, "data": base64.b64encode(nonce + ct).decode("ascii")}
        elif op == "decrypt":
            blob = base64.b64decode(raw_b64)
            if len(blob) < 28:
                resp_obj = {"ok": False, "error": "invalid_blob"}
            else:
                pt = AESGCM(key).decrypt(blob[:12], blob[12:], VAULT_AAD)
                resp_obj = {"ok": True, "data": base64.b64encode(pt).decode("ascii")}
        else:
            resp_obj = {"ok": False, "error": "unknown_op"}

        resp = json.dumps(resp_obj).encode("utf-8")
        _pipe_write_all(handle, struct.pack("<I", len(resp)) + resp)
    except Exception:
        pass
    finally:
        kernel32.FlushFileBuffers(handle)
        kernel32.DisconnectNamedPipe(handle)
        kernel32.CloseHandle(handle)


def run_pipe_server(stop_event: threading.Event) -> None:
    key = _load_or_create_vault_key()
    install_root = _get_allowed_install_root()
    sa, sd = _make_pipe_security_attributes()
    try:
        while not stop_event.is_set():
            handle = kernel32.CreateNamedPipeW(
                PIPE_NAME,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                ctypes.byref(sa),
            )
            if handle == INVALID_HANDLE_VALUE:
                stop_event.wait(0.5)
                continue

            connected = kernel32.ConnectNamedPipe(handle, None)
            if not connected and ctypes.GetLastError() != ERROR_PIPE_CONNECTED:
                kernel32.CloseHandle(handle)
                continue

            if stop_event.is_set():
                kernel32.CloseHandle(handle)
                break

            t = threading.Thread(target=_handle_client, args=(handle, key, install_root), daemon=True)
            t.start()
    finally:
        kernel32.LocalFree(sd)


# ---------------- WINDOWS SERVICE CONTROL MANAGER (PURE CTYPES) ----------------

class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.wintypes.DWORD),
        ("dwCurrentState", ctypes.wintypes.DWORD),
        ("dwControlsAccepted", ctypes.wintypes.DWORD),
        ("dwWin32ExitCode", ctypes.wintypes.DWORD),
        ("dwServiceSpecificExitCode", ctypes.wintypes.DWORD),
        ("dwCheckPoint", ctypes.wintypes.DWORD),
        ("dwWaitHint", ctypes.wintypes.DWORD),
    ]


SERVICE_MAIN_PROC = ctypes.WINFUNCTYPE(None, ctypes.wintypes.DWORD, ctypes.POINTER(ctypes.wintypes.LPWSTR))
HANDLER_PROC = ctypes.WINFUNCTYPE(None, ctypes.wintypes.DWORD)


class SERVICE_TABLE_ENTRYW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", ctypes.wintypes.LPWSTR),
        ("lpServiceProc", SERVICE_MAIN_PROC),
    ]


def run_as_windows_service() -> None:
    advapi32.RegisterServiceCtrlHandlerW.argtypes = [ctypes.wintypes.LPCWSTR, HANDLER_PROC]
    advapi32.RegisterServiceCtrlHandlerW.restype = ctypes.c_void_p
    advapi32.SetServiceStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(SERVICE_STATUS)]
    advapi32.SetServiceStatus.restype = ctypes.wintypes.BOOL
    advapi32.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRYW)]
    advapi32.StartServiceCtrlDispatcherW.restype = ctypes.wintypes.BOOL

    stop_event = threading.Event()
    status_handle = ctypes.c_void_p(0)

    def _set_status(state: int, accepted: int = 0) -> None:
        if not status_handle:
            return
        st = SERVICE_STATUS(SERVICE_WIN32_OWN_PROCESS, state, accepted, 0, 0, 0, 0)
        advapi32.SetServiceStatus(status_handle, ctypes.byref(st))

    @HANDLER_PROC
    def _ctrl_handler(control: int) -> None:
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            _set_status(SERVICE_STOP_PENDING, 0)
            stop_event.set()
            try:
                with open(PIPE_NAME, "r+b", buffering=0):
                    pass
            except OSError:
                pass

    @SERVICE_MAIN_PROC
    def _service_main(_argc: int, _argv) -> None:
        nonlocal status_handle
        status_handle = advapi32.RegisterServiceCtrlHandlerW(SERVICE_NAME, _ctrl_handler)
        _set_status(SERVICE_START_PENDING, 0)
        _set_status(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
        try:
            run_pipe_server(stop_event)
        except Exception as e:
            try:
                os.makedirs(PROGRAM_DATA_DIR, exist_ok=True)
                with open(os.path.join(PROGRAM_DATA_DIR, "service.log"), "a", encoding="utf-8") as lf:
                    lf.write(f"Service error: {e!r}\n")
            except OSError:
                pass
        finally:
            _set_status(SERVICE_STOPPED, 0)

    table = (SERVICE_TABLE_ENTRYW * 2)(
        SERVICE_TABLE_ENTRYW(SERVICE_NAME, _service_main),
        SERVICE_TABLE_ENTRYW(None, SERVICE_MAIN_PROC()),
    )
    advapi32.StartServiceCtrlDispatcherW(table)


if __name__ == "__main__":
    if "--service" in sys.argv:
        run_as_windows_service()
    else:
        run_pipe_server(threading.Event())
