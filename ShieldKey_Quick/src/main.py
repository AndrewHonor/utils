import ctypes
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PySide6.QtCore import QTimer
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon
from qfluentwidgets import Theme, setTheme, setThemeColor
from qframelesswindow.utils import getSystemAccentColor

from core.hotkeys import DEFAULT_HOTKEY, GlobalHotkeyFilter
from core.logger import get_logger, setup_logging
from core.storage import load_settings
from core.updater import APP_VERSION, DEFAULT_UPDATE_URL, UpdateCheckWorker
from ui.palette_window import PaletteWindow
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

    # System tray
    tray = QSystemTrayIcon(create_tray_icon(), app)
    tray.setToolTip(f"ShieldKey_Quick v{APP_VERSION} ({hotkey_filter.current_hotkey})")

    menu = QMenu()
    act_open = QAction(f"Відкрити ({hotkey_filter.current_hotkey})", menu)
    act_open.triggered.connect(palette.show_palette)
    act_add = QAction("Додати ключ...", menu)
    act_add.triggered.connect(lambda: (palette.show_palette(manage=True), palette.open_editor(None, standalone=True)))
    act_cfg = QAction("Налаштування та бекап", menu)
    act_cfg.triggered.connect(lambda: (palette.show_palette(manage=True), palette.open_settings()))
    act_exit = QAction("Вихід", menu)
    act_exit.triggered.connect(app.quit)

    menu.addAction(act_open)
    menu.addAction(act_add)
    menu.addAction(act_cfg)
    menu.addSeparator()
    menu.addAction(act_exit)
    tray.setContextMenu(menu)

    def _sync_hotkey_labels(hk: str) -> None:
        tray.setToolTip(f"ShieldKey_Quick v{APP_VERSION} ({hk})")
        act_open.setText(f"Відкрити ({hk})")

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
            palette.apply_hotkey_result(hotkey_filter.current_hotkey, True)
        else:
            hotkey_filter.register(hotkey_str=prev_hk)
            palette.apply_hotkey_result(
                prev_hk, False, f"Комбінація {new_hk} зайнята іншою програмою"
            )

    palette.hotkey_recording_changed.connect(_on_hotkey_recording)
    palette.hotkey_change_requested.connect(_on_hotkey_change)

    def on_activated(reason) -> None:
        if reason == QSystemTrayIcon.Trigger:
            toggle_palette()

    tray.activated.connect(on_activated)
    tray.show()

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

    # Keep reference to mutex alive for process lifetime
    _ = mutex
    code = app.exec()
    log.info("Exiting ShieldKey_Quick with code %d", code)
    sys.exit(code)


if __name__ == "__main__":
    main()
