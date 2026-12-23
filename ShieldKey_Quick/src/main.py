import ctypes
import os
import subprocess
import sys

# If launched from installed runtime without -I (e.g. legacy shortcut or v1.2.10 updater),
# immediately re-exec in isolated mode (-I) so ShieldKeyVaultService authorizes this process.
if not sys.flags.isolated:
    _main_abs = os.path.abspath(__file__)
    _root_dir = os.path.dirname(os.path.dirname(_main_abs))
    _exe_low = os.path.normcase(os.path.abspath(sys.executable))
    _rt_dir = os.path.normcase(os.path.abspath(os.path.join(_root_dir, "runtime")))
    if _exe_low.startswith(_rt_dir + os.sep):
        subprocess.Popen([sys.executable, "-I", _main_abs, *sys.argv[1:]], close_fds=True)
        sys.exit(0)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PySide6.QtCore import QTimer
from PySide6.QtGui import QCursor
from PySide6.QtWidgets import QApplication, QSystemTrayIcon
from qfluentwidgets import Action, FluentIcon as FIF, RoundMenu, Theme, setTheme, setThemeColor
from qframelesswindow.utils import getSystemAccentColor

from core.hotkeys import DEFAULT_HOTKEY, GlobalHotkeyFilter
from core.logger import get_logger, setup_logging
from core.ntp import NtpCheckWorker
from core.storage import load_settings, run_data_migrations
from core.updater import APP_VERSION, DEFAULT_UPDATE_URL, UpdateCheckWorker
from ui.palette_window import PaletteWindow
from ui.settings_window import SettingsWindow
from ui.theme import create_tray_icon


def main() -> None:
    setup_logging()
    log = get_logger("main")

    # Ensure single instance
    mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Global\\ShieldKey_Quick_SingleInstance")
    if ctypes.windll.kernel32.GetLastError() == 183:
        log.info("Another instance is already running; exiting")
        return

    log.info("Starting ShieldKey_Quick v%s", APP_VERSION)
    run_data_migrations()

    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName("ShieldKey_Quick")
    setTheme(Theme.AUTO)
    try:
        setThemeColor(getSystemAccentColor())
    except Exception:
        pass

    script_path = os.path.abspath(__file__)
    palette = PaletteWindow(script_path)
    palette.quit_requested.connect(app.quit)

    settings_win = SettingsWindow(script_path)
    settings_win.quit_requested.connect(app.quit)
    palette.settings_requested.connect(lambda: (palette.hide(), settings_win.open_window(0)))

    def toggle_palette() -> None:
        if palette.isVisible():
            palette.hide_animated()
        else:
            palette.show_palette()

    # Global hotkey (configurable in Settings, default Ctrl+Alt+2)
    initial_hotkey = str(load_settings().get("hotkey") or DEFAULT_HOTKEY)
    hotkey_filter = GlobalHotkeyFilter()
    hotkey_filter.triggered.connect(toggle_palette)
    app.installNativeEventFilter(hotkey_filter)
    try:
        hotkey_ok = hotkey_filter.register(hotkey_str=initial_hotkey)
    except ValueError:
        initial_hotkey = DEFAULT_HOTKEY
        hotkey_ok = hotkey_filter.register(hotkey_str=DEFAULT_HOTKEY)
    app.aboutToQuit.connect(hotkey_filter.unregister)

    # System tray with native WinUI 3 RoundMenu
    tray = QSystemTrayIcon(create_tray_icon(), app)
    tray.setToolTip(f"ShieldKey_Quick v{APP_VERSION} ({hotkey_filter.current_hotkey})")

    menu = RoundMenu(parent=palette)
    act_open = Action(FIF.SEARCH, f"Відкрити ({hotkey_filter.current_hotkey})")
    act_open.triggered.connect(palette.show_palette)
    act_add = Action(FIF.ADD, "Додати ключ...")
    act_add.triggered.connect(lambda: (palette.show_palette(manage=True), palette.open_editor(None, standalone=True)))
    act_qr = Action(FIF.QRCODE, "Сканувати QR з екрану")
    act_qr.triggered.connect(palette.quick_scan_qr_from_tray)
    act_cfg = Action(FIF.SETTING, "Налаштування")
    act_cfg.triggered.connect(lambda: settings_win.open_window(0))
    act_exit = Action(FIF.POWER_BUTTON, "Вихід")
    act_exit.triggered.connect(app.quit)

    menu.addAction(act_open)
    menu.addAction(act_add)
    menu.addAction(act_qr)
    menu.addSeparator()
    menu.addAction(act_cfg)
    menu.addSeparator()
    menu.addAction(act_exit)

    def _apply_tray_privacy() -> None:
        stealth = bool(load_settings().get("hotkey_only", False))
        hk = hotkey_filter.current_hotkey
        tray.setToolTip(f"ShieldKey_Quick v{APP_VERSION}" if stealth else f"ShieldKey_Quick v{APP_VERSION} ({hk})")
        act_open.setText(f"Відкрити ({hk})")
        for act in (act_open, act_add, act_qr, act_cfg):
            act.setVisible(not stealth)

    def _sync_hotkey_labels(hk: str) -> None:
        _apply_tray_privacy()

    settings_win.privacy_settings_changed.connect(_apply_tray_privacy)
    _apply_tray_privacy()

    def _on_hotkey_recording(recording: bool) -> None:
        if recording:
            hotkey_filter.unregister()
        else:
            hotkey_filter.register(hotkey_str=hotkey_filter.current_hotkey)

    def _on_hotkey_change(new_hk: str) -> None:
        prev_hk = hotkey_filter.current_hotkey
        try:
            ok = hotkey_filter.register(hotkey_str=new_hk)
        except ValueError as e:
            hotkey_filter.register(hotkey_str=prev_hk)
            palette.apply_hotkey_result(prev_hk, False, str(e))
            return
        if ok:
            _sync_hotkey_labels(hotkey_filter.current_hotkey)
            settings_win.apply_hotkey_result(hotkey_filter.current_hotkey, True)
        else:
            hotkey_filter.register(hotkey_str=prev_hk)
            msg = f"Комбінація {new_hk} зайнята іншою програмою"
            settings_win.apply_hotkey_result(prev_hk, False, msg)

    settings_win.hotkey_recording_changed.connect(_on_hotkey_recording)
    settings_win.hotkey_change_requested.connect(_on_hotkey_change)

    def on_activated(reason) -> None:
        if reason == QSystemTrayIcon.Trigger:
            if not bool(load_settings().get("hotkey_only", False)):
                toggle_palette()
        elif reason == QSystemTrayIcon.Context:
            # Ensure native Win11 dismiss-on-click-outside behavior for tray RoundMenu
            try:
                ctypes.windll.user32.SetForegroundWindow(int(palette.winId()))
            except Exception:
                pass
            menu.exec(QCursor.pos())

    tray.activated.connect(on_activated)
    tray.show()
    app.aboutToQuit.connect(tray.hide)

    if not hotkey_ok:
        QTimer.singleShot(
            1200,
            lambda: tray.showMessage(
                "ShieldKey_Quick",
                f"Комбінація {initial_hotkey} зайнята іншою програмою. Змініть її в Налаштуваннях або відкривайте через трей.",
                QSystemTrayIcon.Warning,
                5000,
            ),
        )

    # Show palette immediately on manual launch; stay quiet in tray on Windows autostart (--silent)
    if "--silent" not in sys.argv:
        QTimer.singleShot(150, palette.show_palette)

    # Silent background update check 10s after startup
    bg_workers: list[UpdateCheckWorker] = []

    def run_bg_update_check() -> None:
        url = str(load_settings().get("update_url") or DEFAULT_UPDATE_URL)
        w = UpdateCheckWorker(url)
        w.update_available.connect(palette.prompt_update_from_background)
        w.finished.connect(lambda: bg_workers.remove(w) if w in bg_workers else None)
        w.finished.connect(w.deleteLater)
        bg_workers.append(w)
        w.start()

    QTimer.singleShot(3_000, run_bg_update_check)

    # Background NTP clock-drift check 4s after startup
    def run_bg_ntp_check() -> None:
        nw = NtpCheckWorker()
        nw.checked.connect(palette.handle_startup_ntp_check)
        nw.finished.connect(lambda: bg_workers.remove(nw) if nw in bg_workers else None)
        nw.finished.connect(nw.deleteLater)
        bg_workers.append(nw)
        nw.start()

    QTimer.singleShot(4_000, run_bg_ntp_check)

    # Keep reference to mutex alive for process lifetime
    _ = mutex
    code = app.exec()
    log.info("Exiting ShieldKey_Quick with code %d", code)
    sys.exit(code)


if __name__ == "__main__":
    main()
