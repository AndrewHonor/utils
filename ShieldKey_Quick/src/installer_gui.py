import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import time
import winreg

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor, QPainter, QPen, QPixmap
from PySide6.QtWidgets import QApplication, QFileDialog, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from qframelesswindow import FramelessWindow
from qfluentwidgets import (
    BodyLabel,
    CaptionLabel,
    CardWidget,
    CheckBox,
    FluentIcon as FIF,
    InfoBar,
    InfoBarPosition,
    LineEdit,
    PrimaryPushButton,
    ProgressBar,
    PushButton,
    StrongBodyLabel,
    SubtitleLabel,
    Theme,
    TitleLabel,
    TransparentToolButton,
    isDarkTheme,
    setTheme,
    setThemeColor,
    themeColor,
)
from qframelesswindow.utils import getSystemAccentColor

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
PACKAGE_ROOT = os.path.dirname(SRC_DIR)
RUNTIME_SRC = os.path.join(PACKAGE_ROOT, "runtime")

sys.path.insert(0, SRC_DIR)
from core.updater import APP_VERSION, RUNTIME_SCHEMA  # noqa: E402
from core.vault_service import PROGRAM_DATA_DIR, SERVICE_NAME  # noqa: E402

APP_NAME = "ShieldKey_Quick"
RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
UNINSTALL_KEY_PATH = rf"Software\Microsoft\Windows\CurrentVersion\Uninstall\{APP_NAME}"


def render_crisp_logo(size: int = 64) -> QPixmap:
    """Render razor-sharp vector logo at native resolution."""
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    s = size / 64.0
    accent = themeColor()

    p.setBrush(QColor("#14161c"))
    p.setPen(QPen(accent, 3.2 * s))
    p.drawRoundedRect(int(3 * s), int(3 * s), int(58 * s), int(58 * s), int(14 * s), int(14 * s))

    p.setBrush(Qt.NoBrush)
    p.setPen(QPen(accent, 4.5 * s))
    p.drawEllipse(int(14 * s), int(22 * s), int(18 * s), int(18 * s))

    p.setBrush(accent)
    p.setPen(Qt.NoPen)
    p.drawRoundedRect(int(30 * s), int(28 * s), int(21 * s), int(6 * s), int(3 * s), int(3 * s))
    p.drawRoundedRect(int(41 * s), int(33 * s), int(5 * s), int(8 * s), int(2 * s), int(2 * s))
    p.drawRoundedRect(int(47 * s), int(33 * s), int(4 * s), int(6 * s), int(2 * s), int(2 * s))
    p.end()
    return pm


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    params = " ".join(f'"{a}"' for a in sys.argv)
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    return int(ret) > 32


def default_install_dir() -> str:
    pf = os.environ.get("ProgramFiles") or r"C:\Program Files"
    return os.path.join(pf, APP_NAME)


def install_vault_service(pythonw_exe: str, vault_service_py: str) -> None:
    """Install and start the SYSTEM App-Bound Encryption service + lock ProgramData ACL."""
    os.makedirs(PROGRAM_DATA_DIR, exist_ok=True)
    # Lock ProgramData\ShieldKey_Quick so ONLY SYSTEM has access
    subprocess.run(
        ["icacls", PROGRAM_DATA_DIR, "/inheritance:r", "/grant:r", "SYSTEM:(OI)(CI)F"],
        creationflags=0x08000000,
        check=False,
    )
    subprocess.run(["sc", "stop", SERVICE_NAME], creationflags=0x08000000, check=False)
    subprocess.run(["sc", "delete", SERVICE_NAME], creationflags=0x08000000, check=False)
    time.sleep(0.4)

    bin_path = f'"{pythonw_exe}" -I "{vault_service_py}" --service'
    subprocess.run(
        [
            "sc",
            "create",
            SERVICE_NAME,
            "binPath=",
            bin_path,
            "start=",
            "auto",
            "obj=",
            "LocalSystem",
            "DisplayName=",
            "ShieldKey Quick Vault Service",
        ],
        creationflags=0x08000000,
        check=True,
    )
    subprocess.run(
        [
            "sc",
            "description",
            SERVICE_NAME,
            "App-Bound Encryption vault service for ShieldKey_Quick (SYSTEM-protected key storage).",
        ],
        creationflags=0x08000000,
        check=False,
    )
    subprocess.run(["sc", "start", SERVICE_NAME], creationflags=0x08000000, check=False)


def uninstall_vault_service(wipe_key: bool = False) -> None:
    subprocess.run(["sc", "stop", SERVICE_NAME], creationflags=0x08000000, check=False)
    time.sleep(0.4)
    subprocess.run(["sc", "delete", SERVICE_NAME], creationflags=0x08000000, check=False)
    if wipe_key and os.path.isdir(PROGRAM_DATA_DIR):
        shutil.rmtree(PROGRAM_DATA_DIR, ignore_errors=True)


def get_shortcut_paths() -> tuple[str, str]:
    desktop = os.path.join(os.path.expanduser("~"), "Desktop", f"{APP_NAME}.lnk")
    start_menu = os.path.join(
        os.environ.get("APPDATA", ""),
        "Microsoft",
        "Windows",
        "Start Menu",
        "Programs",
        f"{APP_NAME}.lnk",
    )
    return desktop, start_menu


def create_shortcut(lnk_path: str, target_exe: str, arguments: str, work_dir: str, icon_path: str) -> None:
    """Create a Windows .lnk shortcut safely via environment variables (no command injection)."""
    env = os.environ.copy()
    env["SK_LNK_PATH"] = lnk_path
    env["SK_LNK_TARGET"] = target_exe
    env["SK_LNK_ARGS"] = arguments
    env["SK_LNK_WORKDIR"] = work_dir
    env["SK_LNK_ICON"] = icon_path
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        "$s = $ws.CreateShortcut($env:SK_LNK_PATH); "
        "$s.TargetPath = $env:SK_LNK_TARGET; "
        "$s.Arguments = $env:SK_LNK_ARGS; "
        "$s.WorkingDirectory = $env:SK_LNK_WORKDIR; "
        "$s.IconLocation = $env:SK_LNK_ICON; "
        "$s.Save()"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
        env=env,
        creationflags=0x08000000,
        check=False,
    )


def stop_running_app(target_dir: str) -> None:
    """Gracefully stop any running ShieldKey_Quick main.py process before replacing/removing files."""
    env = os.environ.copy()
    env["SK_TARGET_NORM"] = os.path.abspath(target_dir).lower()
    env["SK_SELF_PID"] = str(os.getpid())
    ps = (
        "Get-CimInstance Win32_Process -Filter \"Name='pythonw.exe' OR Name='python.exe'\" "
        "| Where-Object { $_.ProcessId -ne [int]$env:SK_SELF_PID -and $_.CommandLine -and "
        "($_.CommandLine.ToLower().Contains('main.py') -and "
        "($_.CommandLine.ToLower().Contains($env:SK_TARGET_NORM) -or $_.CommandLine.ToLower().Contains('shieldkey_quick'))) } "
        "| ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
        env=env,
        creationflags=0x08000000,
        check=False,
    )
    time.sleep(0.4)


def set_windows_autostart(enabled: bool, pythonw_exe: str = "", main_py: str = "") -> None:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
        if enabled:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, f'"{pythonw_exe}" -I "{main_py}" --silent')
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except FileNotFoundError:
                pass


def register_uninstaller(target_dir: str, pythonw_exe: str, installer_py: str, icon_path: str) -> None:
    """Register ShieldKey_Quick in Windows Installed Apps (Add/Remove Programs)."""
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
        winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, APP_VERSION)
        winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, APP_NAME)
        winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, icon_path)
        winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, target_dir)
        winreg.SetValueEx(
            key,
            "UninstallString",
            0,
            winreg.REG_SZ,
            f'"{pythonw_exe}" "{installer_py}" --uninstall',
        )
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)


def unregister_uninstaller() -> None:
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY_PATH)
    except FileNotFoundError:
        pass
    except OSError:
        pass


class InstallWorker(QThread):
    progress = Signal(int, str)
    finished_ok = Signal(str, str)
    failed = Signal(str)

    def __init__(self, target_dir: str, desktop_lnk: bool, startmenu_lnk: bool, autostart: bool) -> None:
        super().__init__()
        self.target_dir = target_dir
        self.desktop_lnk = desktop_lnk
        self.startmenu_lnk = startmenu_lnk
        self.autostart = autostart

    def run(self) -> None:
        try:
            self.progress.emit(10, "Перевірка запущених процесів та служби...")
            stop_running_app(self.target_dir)
            subprocess.run(["sc", "stop", SERVICE_NAME], creationflags=0x08000000, check=False)
            time.sleep(0.3)

            os.makedirs(self.target_dir, exist_ok=True)
            dst_src = os.path.join(self.target_dir, "src")
            dst_runtime = os.path.join(self.target_dir, "runtime")

            self.progress.emit(22, "Копіювання файлів програми...")
            if os.path.abspath(SRC_DIR) != os.path.abspath(dst_src):
                if os.path.exists(dst_src):
                    shutil.rmtree(dst_src)
                shutil.copytree(SRC_DIR, dst_src, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

            schema_marker = os.path.join(dst_runtime, ".runtime_schema")
            installed_schema = ""
            if os.path.isfile(schema_marker):
                try:
                    installed_schema = open(schema_marker, "r", encoding="utf-8").read().strip()
                except OSError:
                    pass

            if os.path.isdir(RUNTIME_SRC) and os.path.abspath(RUNTIME_SRC) != os.path.abspath(dst_runtime):
                need_runtime = (
                    not os.path.isfile(os.path.join(dst_runtime, "pythonw.exe"))
                    or installed_schema != str(RUNTIME_SCHEMA)
                )
                if need_runtime:
                    self.progress.emit(48, "Встановлення середовища Python...")
                    if os.path.exists(dst_runtime):
                        shutil.rmtree(dst_runtime)
                    shutil.copytree(RUNTIME_SRC, dst_runtime, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
                    with open(schema_marker, "w", encoding="utf-8") as mf:
                        mf.write(str(RUNTIME_SCHEMA))
                else:
                    self.progress.emit(65, "Середовище Python актуальне...")

            pythonw = os.path.join(dst_runtime, "pythonw.exe")
            if not os.path.isfile(pythonw):
                pythonw = sys.executable
                if pythonw.lower().endswith("python.exe") and os.path.isfile(pythonw[:-10] + "pythonw.exe"):
                    pythonw = pythonw[:-10] + "pythonw.exe"

            main_py = os.path.join(dst_src, "main.py")
            installer_py = os.path.join(dst_src, "installer_gui.py")
            ico_path = os.path.join(dst_src, "app.ico")

            self.progress.emit(80, "Створення ярликів...")
            desktop_lnk_path, start_lnk_path = get_shortcut_paths()
            if self.desktop_lnk and os.path.isdir(os.path.dirname(desktop_lnk_path)):
                create_shortcut(desktop_lnk_path, pythonw, f'-I "{main_py}"', dst_src, ico_path)

            if self.startmenu_lnk and os.path.isdir(os.path.dirname(start_lnk_path)):
                create_shortcut(start_lnk_path, pythonw, f'-I "{main_py}"', dst_src, ico_path)

            self.progress.emit(88, "Налаштування служби захисту (SYSTEM)...")
            vault_py = os.path.join(dst_src, "core", "vault_service.py")
            if is_admin() and os.path.isfile(vault_py):
                install_vault_service(pythonw, vault_py)

            self.progress.emit(94, "Реєстрація в системі...")
            set_windows_autostart(self.autostart, pythonw, main_py)
            register_uninstaller(self.target_dir, pythonw, installer_py, ico_path)

            self.progress.emit(100, f"Готово! {APP_NAME} v{APP_VERSION} встановлено.")
            self.finished_ok.emit(pythonw, main_py)
        except Exception as e:
            self.failed.emit(str(e))


class InstallerWindow(FramelessWindow):
    def __init__(self) -> None:
        super().__init__()
        self.titleBar.hide()
        self.setFixedSize(640, 410)
        self.setStyleSheet("InstallerWindow { background: transparent; }")
        self.windowEffect.setMicaEffect(self.winId(), isDarkMode=isDarkTheme())

        self._drag_pos = None
        self._installed_cmd: tuple[str, str] | None = None
        self._worker: InstallWorker | None = None

        self._build_ui()

    def _build_ui(self) -> None:
        main_row = QHBoxLayout(self)
        main_row.setContentsMargins(0, 0, 0, 0)
        main_row.setSpacing(0)

        # ---- LEFT BRAND SIDEBAR ----
        sidebar = QWidget(self)
        sidebar.setFixedWidth(215)
        sidebar.setStyleSheet(
            "background: rgba(255, 255, 255, 10); border-right: 1px solid rgba(255, 255, 255, 16);"
            if isDarkTheme()
            else "background: rgba(0, 0, 0, 10); border-right: 1px solid rgba(0, 0, 0, 16);"
        )
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(22, 28, 20, 22)
        sb.setSpacing(10)

        logo = QLabel()
        logo.setPixmap(render_crisp_logo(60))
        logo.setStyleSheet("background: transparent; border: none;")
        sb.addWidget(logo)

        app_name = TitleLabel(APP_NAME)
        app_name.setStyleSheet("background: transparent; border: none;")
        sb.addWidget(app_name)

        ver_badge = CaptionLabel(f"Версія v{APP_VERSION}")
        ver_badge.setStyleSheet(
            f"color: {themeColor().name()}; background: transparent; border: none; font-weight: 600;"
        )
        sb.addWidget(ver_badge)

        sb.addSpacing(14)

        for feat in (
            "•  Windows DPAPI + AES-256-GCM",
            "•  Хоткей Ctrl + Alt + 2",
            "•  Захист буфера від Win+V",
            "•  Безпечні оновлення SHA-256",
        ):
            lbl = CaptionLabel(feat)
            lbl.setStyleSheet("background: transparent; border: none;")
            sb.addWidget(lbl)

        sb.addStretch()
        foot = CaptionLabel("Windows 11 Fluent Edition")
        foot.setStyleSheet("background: transparent; border: none; opacity: 0.6;")
        sb.addWidget(foot)
        main_row.addWidget(sidebar)

        # ---- RIGHT CONTENT PANEL ----
        right = QWidget(self)
        right.setStyleSheet("background: transparent;")
        rv = QVBoxLayout(right)
        rv.setContentsMargins(22, 16, 22, 20)
        rv.setSpacing(12)

        hdr = QHBoxLayout()
        hdr.addWidget(SubtitleLabel("Майстер встановлення"))
        hdr.addStretch()
        close_btn = TransparentToolButton(FIF.CLOSE)
        close_btn.setFixedSize(32, 32)
        close_btn.clicked.connect(self.close)
        hdr.addWidget(close_btn)
        rv.addLayout(hdr)

        path_card = CardWidget(self)
        path_card.setBorderRadius(8)
        pc_l = QVBoxLayout(path_card)
        pc_l.setContentsMargins(14, 12, 14, 12)
        pc_l.setSpacing(8)
        pc_l.addWidget(StrongBodyLabel("Папка встановлення"))

        path_row = QHBoxLayout()
        path_row.setSpacing(8)
        self.path_in = LineEdit()
        self.path_in.setText(default_install_dir())
        browse_btn = PushButton(FIF.FOLDER, "Огляд")
        browse_btn.clicked.connect(self._browse)
        path_row.addWidget(self.path_in, 1)
        path_row.addWidget(browse_btn)
        pc_l.addLayout(path_row)
        rv.addWidget(path_card)

        opt_card = CardWidget(self)
        opt_card.setBorderRadius(8)
        oc_l = QVBoxLayout(opt_card)
        oc_l.setContentsMargins(14, 12, 14, 12)
        oc_l.setSpacing(9)
        oc_l.addWidget(StrongBodyLabel("Параметри"))

        self.chk_desktop = CheckBox("Створити ярлик на Робочому столі")
        self.chk_desktop.setChecked(True)
        self.chk_startmenu = CheckBox("Створити ярлик у меню «Пуск»")
        self.chk_startmenu.setChecked(True)
        self.chk_autostart = CheckBox("Запускати разом із Windows")
        self.chk_autostart.setChecked(True)

        oc_l.addWidget(self.chk_desktop)
        oc_l.addWidget(self.chk_startmenu)
        oc_l.addWidget(self.chk_autostart)
        rv.addWidget(opt_card)

        self.status_lbl = CaptionLabel("")
        self.progress_bar = ProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(False)
        rv.addWidget(self.status_lbl)
        rv.addWidget(self.progress_bar)

        rv.addStretch()

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.cancel_btn = PushButton("Скасувати")
        self.cancel_btn.clicked.connect(self.close)
        btn_row.addStretch()
        btn_row.addWidget(self.cancel_btn)

        self.install_btn = PrimaryPushButton(FIF.DOWNLOAD, "Встановити")
        self.install_btn.clicked.connect(self._start_install)
        self.launch_btn = PrimaryPushButton(FIF.PLAY, f"Запустити {APP_NAME}")
        self.launch_btn.setVisible(False)
        self.launch_btn.clicked.connect(self._launch_and_exit)
        btn_row.addWidget(self.install_btn)
        btn_row.addWidget(self.launch_btn)
        rv.addLayout(btn_row)

        main_row.addWidget(right, 1)

    def _browse(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Обрати папку встановлення", self.path_in.text())
        if d:
            self.path_in.setText(os.path.join(d, APP_NAME))

    def _start_install(self) -> None:
        target = self.path_in.text().strip()
        if not target:
            return
        self.install_btn.setEnabled(False)
        self.cancel_btn.setEnabled(False)
        self.path_in.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(5)

        w = InstallWorker(
            target,
            self.chk_desktop.isChecked(),
            self.chk_startmenu.isChecked(),
            self.chk_autostart.isChecked(),
        )
        w.progress.connect(self._on_progress)
        w.finished_ok.connect(self._on_done)
        w.failed.connect(self._on_failed)
        self._worker = w
        w.start()

    def _on_progress(self, val: int, text: str) -> None:
        self.progress_bar.setValue(val)
        self.status_lbl.setText(f"{text}  ({val}%)")

    def _on_done(self, pythonw: str, main_py: str) -> None:
        self._installed_cmd = (pythonw, main_py)
        self.install_btn.setVisible(False)
        self.cancel_btn.setText("Закрити")
        self.cancel_btn.setEnabled(True)
        self.launch_btn.setVisible(True)
        InfoBar.success("", f"{APP_NAME} успішно встановлено!", isClosable=False, position=InfoBarPosition.TOP, duration=2500, parent=self)

    def _on_failed(self, err: str) -> None:
        self.install_btn.setEnabled(True)
        self.cancel_btn.setEnabled(True)
        self.path_in.setEnabled(True)
        InfoBar.error("Помилка", err, isClosable=True, position=InfoBarPosition.TOP, duration=4000, parent=self)

    def _launch_and_exit(self) -> None:
        if self._installed_cmd:
            pythonw, main_py = self._installed_cmd
            subprocess.Popen([pythonw, "-I", main_py], cwd=os.path.dirname(main_py), close_fds=True)
        self.close()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton and event.position().y() < 60:
            self._drag_pos = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if self._drag_pos is not None and event.buttons() & Qt.LeftButton:
            self.move(event.globalPosition().toPoint() - self._drag_pos)
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        self._drag_pos = None
        super().mouseReleaseEvent(event)


class UninstallerWindow(FramelessWindow):
    def __init__(self, install_dir: str) -> None:
        super().__init__()
        self.install_dir = install_dir
        self.titleBar.hide()
        self.setFixedSize(460, 270)
        self.setStyleSheet("UninstallerWindow { background: transparent; }")
        self.windowEffect.setMicaEffect(self.winId(), isDarkMode=isDarkTheme())
        self._drag_pos = None
        self._build_ui()

    def _build_ui(self) -> None:
        v = QVBoxLayout(self)
        v.setContentsMargins(24, 20, 24, 20)
        v.setSpacing(12)

        hdr = QHBoxLayout()
        hdr.addWidget(SubtitleLabel(f"Видалення {APP_NAME}"))
        hdr.addStretch()
        close_btn = TransparentToolButton(FIF.CLOSE)
        close_btn.setFixedSize(32, 32)
        close_btn.clicked.connect(self.close)
        hdr.addWidget(close_btn)
        v.addLayout(hdr)

        v.addWidget(BodyLabel(f"Програму буде видалено з:\n{self.install_dir}"))

        self.chk_wipe_data = CheckBox("Також видалити збережені 2FA-ключі та налаштування")
        self.chk_wipe_data.setChecked(False)
        v.addWidget(self.chk_wipe_data)

        v.addWidget(CaptionLabel("За замовчуванням ваші 2FA-ключі в %APPDATA% зберігаються."))
        v.addStretch()

        row = QHBoxLayout()
        row.addStretch()
        cancel_btn = PushButton("Скасувати")
        cancel_btn.clicked.connect(self.close)
        self.rm_btn = PrimaryPushButton(FIF.DELETE, "Видалити")
        self.rm_btn.clicked.connect(self._do_uninstall)
        row.addWidget(cancel_btn)
        row.addWidget(self.rm_btn)
        v.addLayout(row)

    def _do_uninstall(self) -> None:
        self.rm_btn.setEnabled(False)
        stop_running_app(self.install_dir)
        uninstall_vault_service(wipe_key=self.chk_wipe_data.isChecked())
        set_windows_autostart(False)
        unregister_uninstaller()

        for lnk in get_shortcut_paths():
            if os.path.isfile(lnk):
                try:
                    os.remove(lnk)
                except OSError:
                    pass

        if self.chk_wipe_data.isChecked():
            data_dir = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), APP_NAME)
            if os.path.isdir(data_dir):
                shutil.rmtree(data_dir, ignore_errors=True)

        # Schedule self-removal of install_dir after this process exits
        pid = os.getpid()
        bat_path = os.path.join(tempfile.gettempdir(), f"shieldkey_uninstall_{pid}.cmd")
        bat = (
            "@echo off\r\n"
            "set /a tries=0\r\n"
            ":waitloop\r\n"
            f'tasklist /FI "PID eq {pid}" 2>nul | find "{pid}" >nul\r\n'
            "if not errorlevel 1 (\r\n"
            "  set /a tries+=1\r\n"
            "  if %tries% GEQ 20 goto clean\r\n"
            "  timeout /t 1 /nobreak >nul\r\n"
            "  goto waitloop\r\n"
            ")\r\n"
            ":clean\r\n"
            f'if exist "{self.install_dir}" rmdir /s /q "{self.install_dir}"\r\n'
            'del "%~f0"\r\n'
        )
        with open(bat_path, "w", encoding="utf-8") as f:
            f.write(bat)
        subprocess.Popen(["cmd.exe", "/c", bat_path], creationflags=0x08000000, close_fds=True)
        self.close()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton and event.position().y() < 50:
            self._drag_pos = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if self._drag_pos is not None and event.buttons() & Qt.LeftButton:
            self.move(event.globalPosition().toPoint() - self._drag_pos)
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        self._drag_pos = None
        super().mouseReleaseEvent(event)


def main() -> None:
    if not is_admin() and "--no-elevate" not in sys.argv:
        relaunch_as_admin()
        return

    app = QApplication(sys.argv)
    setTheme(Theme.AUTO)
    try:
        setThemeColor(getSystemAccentColor())
    except Exception:
        pass
    if "--uninstall" in sys.argv:
        win = UninstallerWindow(PACKAGE_ROOT)
    else:
        win = InstallerWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
