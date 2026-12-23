import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from PySide6.QtCore import QThread, Signal

from core.logger import get_logger

log = get_logger("updater")

APP_VERSION = "1.2.12"
RUNTIME_SCHEMA = 2
GITHUB_REPO = "AndrewHonor/utils"
GITHUB_TAG_PREFIX = "shieldkey-quick-v"
GITHUB_UPDATE_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases"
DEFAULT_UPDATE_URL = GITHUB_UPDATE_URL
MAX_UPDATE_BYTES = 50 * 1024 * 1024  # 50 MB safety cap for src update zip


def _parse_ver(v) -> tuple[int, ...]:
    if isinstance(v, int):
        return (v, 0, 0)
    parts = [int(x) for x in str(v).strip().lstrip("vV").split(".") if x.isdigit()]
    return tuple(parts) if parts else (0, 0, 0)


def _validate_url(url: str) -> str:
    u = (url or "").strip()
    parsed = urllib.parse.urlparse(u)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Некоректний URL оновлення (дозволено лише http/https)")
    return u


def _safe_extract_zip(zf: zipfile.ZipFile, dest_dir: str) -> None:
    """Extract zip safely while preventing Zip Slip (path traversal) attacks."""
    dest_real = os.path.realpath(dest_dir)
    for member in zf.infolist():
        if member.is_dir():
            continue
        target_path = os.path.realpath(os.path.join(dest_real, member.filename))
        if not (target_path == dest_real or target_path.startswith(dest_real + os.sep)):
            raise ValueError(f"Небезпечний шлях в архіві оновлення: {member.filename}")
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        with zf.open(member, "r") as src_f, open(target_path, "wb") as dst_f:
            shutil.copyfileobj(src_f, dst_f)


def _parse_github_releases(releases: list) -> dict | None:
    """Find the latest shieldkey-quick-v* release from GitHub Releases API."""
    best: tuple[tuple[int, ...], dict] | None = None
    for rel in releases:
        if not isinstance(rel, dict) or rel.get("draft") or rel.get("prerelease"):
            continue
        tag = str(rel.get("tag_name") or "").strip()
        if not tag.lower().startswith(GITHUB_TAG_PREFIX):
            continue
        ver_str = tag[len(GITHUB_TAG_PREFIX) :].strip()
        ver_tuple = _parse_ver(ver_str)
        if ver_tuple <= _parse_ver(APP_VERSION):
            continue
        zip_url = ""
        sha256 = ""
        for asset in rel.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "")
            if name.lower() == "shieldkey_quick_update.zip":
                zip_url = str(asset.get("browser_download_url") or "").strip()
                digest = str(asset.get("digest") or "").strip()
                if digest.lower().startswith("sha256:"):
                    sha256 = digest.split(":", 1)[1].strip().lower()
                break
        if zip_url and (best is None or ver_tuple > best[0]):
            _validate_url(zip_url)
            best = (
                ver_tuple,
                {
                    "version": ver_str,
                    "url": zip_url,
                    "sha256": sha256,
                    "requires_full_setup": False,
                },
            )
    return best[1] if best is not None else None


def check_for_update(update_url: str, timeout: float = 8.0) -> dict | None:
    """Check GitHub Releases API (by tag prefix) or custom version.json for a newer version."""
    url = _validate_url(update_url)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"ShieldKey_Quick/{APP_VERSION}",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read(524288).decode("utf-8"))

    if isinstance(data, list):
        return _parse_github_releases(data)

    remote_raw = str(data.get("version") or "0.0.0").strip()
    zip_url = str(data.get("url") or data.get("download_url") or "").strip()
    expected_sha256 = str(data.get("sha256") or "").strip().lower()
    req_schema = int(data.get("runtime_schema") or 1)

    if _parse_ver(remote_raw) > _parse_ver(APP_VERSION) and zip_url:
        _validate_url(zip_url)
        return {
            "version": remote_raw,
            "url": zip_url,
            "sha256": expected_sha256,
            "requires_full_setup": req_schema > RUNTIME_SCHEMA,
        }
    return None


def download_and_stage_update(update_info: dict) -> str:
    """Download update zip, verify SHA-256, and extract into an isolated staging directory."""
    if update_info.get("requires_full_setup"):
        raise RuntimeError(
            "Це оновлення потребує нові бібліотеки середовища. "
            "Завантажте та запустіть повний інсталятор ShieldKey_Quick_Setup.zip."
        )

    url = _validate_url(update_info["url"])
    expected_sha256 = (update_info.get("sha256") or "").strip().lower()
    if not url.lower().endswith(".zip"):
        raise ValueError("Підтримуються лише .zip пакети оновлення")

    staging_dir = os.path.join(tempfile.gettempdir(), f"shieldkey_update_stage_{os.getpid()}")
    zip_path = os.path.join(tempfile.gettempdir(), f"shieldkey_update_{os.getpid()}.zip")

    req = urllib.request.Request(url, headers={"User-Agent": f"ShieldKey_Quick/{APP_VERSION}"})
    hasher = hashlib.sha256()
    total_read = 0

    try:
        with urllib.request.urlopen(req, timeout=60) as resp, open(zip_path, "wb") as f:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total_read += len(chunk)
                if total_read > MAX_UPDATE_BYTES:
                    raise ValueError("Файл оновлення перевищує допустимий розмір")
                hasher.update(chunk)
                f.write(chunk)

        actual_sha256 = hasher.hexdigest().lower()
        if expected_sha256 and actual_sha256 != expected_sha256:
            raise ValueError("Контрольна сума SHA-256 оновлення не збігається! Оновлення скасовано.")
        if not expected_sha256:
            log.warning("Update manifest has no sha256 field; proceeding without hash verification")

        if os.path.exists(staging_dir):
            shutil.rmtree(staging_dir, ignore_errors=True)
        os.makedirs(staging_dir, exist_ok=True)

        with zipfile.ZipFile(zip_path, "r") as zf:
            _safe_extract_zip(zf, staging_dir)

        if not os.path.isfile(os.path.join(staging_dir, "main.py")):
            raise ValueError("Некоректний архів оновлення: відсутній main.py")

        return staging_dir
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise
    finally:
        if os.path.exists(zip_path):
            try:
                os.remove(zip_path)
            except OSError:
                pass


def launch_staged_update_swap(staging_dir: str) -> None:
    """Spawn detached updater script that waits for current PID exit, atomically swaps src/, and relaunches."""
    src_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    app_root = os.path.dirname(src_dir)
    backup_dir = os.path.join(app_root, "src_prev_bak")
    pid = os.getpid()

    pythonw = sys.executable
    if pythonw.lower().endswith("python.exe") and os.path.isfile(pythonw[:-10] + "pythonw.exe"):
        pythonw = pythonw[:-10] + "pythonw.exe"
    main_py = os.path.join(src_dir, "main.py")

    bat_path = os.path.join(tempfile.gettempdir(), f"shieldkey_swap_{pid}.cmd")
    bat_content = (
        "@echo off\r\n"
        "setlocal\r\n"
        "set /a tries=0\r\n"
        ":waitloop\r\n"
        f'tasklist /FI "PID eq {pid}" 2>nul | find "{pid}" >nul\r\n'
        "if not errorlevel 1 (\r\n"
        "  set /a tries+=1\r\n"
        "  if %tries% GEQ 30 goto do_swap\r\n"
        "  timeout /t 1 /nobreak >nul\r\n"
        "  goto waitloop\r\n"
        ")\r\n"
        ":do_swap\r\n"
        "sc stop ShieldKeyVaultService >nul 2>&1\r\n"
        'taskkill /F /FI "SERVICES eq ShieldKeyVaultService" >nul 2>&1\r\n'
        "timeout /t 1 /nobreak >nul\r\n"
        f'if exist "{backup_dir}" rmdir /s /q "{backup_dir}"\r\n'
        f'robocopy "{src_dir}" "{backup_dir}" /MIR /R:2 /W:1 /NFL /NDL /NJH /NJS >nul\r\n'
        f'robocopy "{staging_dir}" "{src_dir}" /MIR /R:3 /W:1 /NFL /NDL /NJH /NJS >nul\r\n'
        "if errorlevel 8 goto rollback\r\n"
        f'rmdir /s /q "{backup_dir}" >nul 2>&1\r\n'
        f'rmdir /s /q "{staging_dir}" >nul 2>&1\r\n'
        "sc start ShieldKeyVaultService >nul 2>&1\r\n"
        f'start "" "{pythonw}" -I "{main_py}"\r\n'
        'del "%~f0"\r\n'
        "exit /b 0\r\n"
        ":rollback\r\n"
        f'if exist "{backup_dir}" robocopy "{backup_dir}" "{src_dir}" /MIR /R:2 /W:1 /NFL /NDL /NJH /NJS >nul\r\n'
        f'if exist "{staging_dir}" rmdir /s /q "{staging_dir}" >nul 2>&1\r\n'
        "sc start ShieldKeyVaultService >nul 2>&1\r\n"
        f'start "" "{pythonw}" -I "{main_py}"\r\n'
        'del "%~f0"\r\n'
    )
    with open(bat_path, "w", encoding="utf-8") as f:
        f.write(bat_content)

    # Check if we have write permission to src_dir (e.g. Program Files requires UAC)
    need_uac = False
    probe = os.path.join(src_dir, f".write_probe_{pid}")
    try:
        with open(probe, "wb") as pf:
            pf.write(b"1")
        os.remove(probe)
    except OSError:
        need_uac = True

    log.info("Launching atomic update swap script for PID %d (uac=%s)", pid, need_uac)
    if need_uac:
        ctypes.windll.shell32.ShellExecuteW(None, "runas", "cmd.exe", f'/c "{bat_path}"', None, 0)
    else:
        subprocess.Popen(["cmd.exe", "/c", bat_path], creationflags=0x08000000, close_fds=True)


class UpdateCheckWorker(QThread):
    update_available = Signal(dict)  # update_info dict
    up_to_date = Signal()
    failed = Signal(str)

    def __init__(self, update_url: str, parent=None) -> None:
        super().__init__(parent)
        self.update_url = update_url

    def run(self) -> None:
        try:
            res = check_for_update(self.update_url)
            if res:
                self.update_available.emit(res)
            else:
                self.up_to_date.emit()
        except Exception as e:
            log.warning("Update check failed: %s", e)
            self.failed.emit(str(e))


class UpdateDownloadWorker(QThread):
    staged_ready = Signal(str)  # staging_dir
    failed = Signal(str)

    def __init__(self, update_info: dict, parent=None) -> None:
        super().__init__(parent)
        self.update_info = update_info

    def run(self) -> None:
        try:
            staging_dir = download_and_stage_update(self.update_info)
            self.staged_ready.emit(staging_dir)
        except Exception as e:
            log.error("Update download/stage failed: %s", e)
            self.failed.emit(str(e))
