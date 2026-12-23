"""Standalone WinUI 3 Settings Window (680x480, left navigation + SettingRowCards)."""

from __future__ import annotations

import os
import subprocess
import sys

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import QApplication, QFileDialog, QHBoxLayout, QStackedWidget, QVBoxLayout, QWidget

from qframelesswindow import FramelessWindow
from qfluentwidgets import (
    BodyLabel,
    CaptionLabel,
    FluentIcon as FIF,
    IconWidget,
    InfoBar,
    InfoBarPosition,
    MessageBox,
    PushButton,
    StrongBodyLabel,
    TransparentToolButton,
    isDarkTheme,
    themeColor,
)

from core.hotkeys import DEFAULT_HOTKEY
from core.importers import (
    ImportPasswordRequiredError,
    decode_qr_from_clipboard,
    decode_qr_from_screen,
    export_2fas_file,
    export_otpauth_txt,
    import_from_file,
)
from core.ntp import NtpCheckWorker
from core.otp import get_time_offset, set_time_offset
from core.storage import (
    DATA_DIR,
    export_encrypted_backup,
    load_accounts,
    load_settings,
    save_accounts,
    save_settings,
)
from core.updater import (
    APP_VERSION,
    DEFAULT_UPDATE_URL,
    UpdateCheckWorker,
    UpdateDownloadWorker,
    launch_staged_update_swap,
)
from core.vault_client import is_vault_service_available
from core.win_utils import is_autostart_enabled, set_autostart
from ui.dialogs import PasswordPrompt, SelectiveExportDialog
from ui.settings_tabs import build_data_tab, build_general_tab, build_system_tab


class _NavItem(QWidget):
    clicked = Signal()

    def __init__(self, icon, label: str, parent=None) -> None:
        super().__init__(parent)
        self.setFixedHeight(36)
        self.setCursor(Qt.PointingHandCursor)
        self.setAttribute(Qt.WA_StyledBackground, True)
        row = QHBoxLayout(self)
        row.setContentsMargins(12, 0, 10, 0)
        row.setSpacing(10)
        ic = IconWidget(icon, self)
        ic.setFixedSize(16, 16)
        self.lbl = BodyLabel(label, self)
        self.lbl.setStyleSheet("background: transparent; border: none;")
        row.addWidget(ic)
        row.addWidget(self.lbl)
        row.addStretch()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
            event.accept()
            return
        super().mousePressEvent(event)


class SettingsWindow(FramelessWindow):
    quit_requested = Signal()
    hotkey_recording_changed = Signal(bool)
    hotkey_change_requested = Signal(str)
    privacy_settings_changed = Signal()

    def __init__(self, script_path: str) -> None:
        super().__init__()
        self.script_path = script_path
        self.titleBar.hide()
        self.setFixedSize(680, 480)
        self.setStyleSheet("SettingsWindow { background: transparent; }")
        self.windowEffect.setMicaEffect(self.winId(), isDarkMode=isDarkTheme())

        self.settings: dict = load_settings()
        self._active_workers: list = []
        self._drag_pos = None
        self._nav_buttons: list[_NavItem] = []

        self._build_ui()

    def _build_ui(self) -> None:
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Left navigation rail
        nav = QWidget(self)
        nav.setFixedWidth(178)
        dark = isDarkTheme()
        nav.setStyleSheet(
            "background: rgba(255,255,255,8); border-right: 1px solid rgba(255,255,255,14);"
            if dark
            else "background: rgba(0,0,0,6); border-right: 1px solid rgba(0,0,0,12);"
        )
        nv = QVBoxLayout(nav)
        nv.setContentsMargins(12, 18, 12, 14)
        nv.setSpacing(6)

        brand = StrongBodyLabel("ShieldKey_Quick", nav)
        brand.setStyleSheet("background: transparent; border: none; font-size: 14px;")
        ver = CaptionLabel(f"Версія v{APP_VERSION}", nav)
        ver.setStyleSheet(f"color: {themeColor().name()}; background: transparent; border: none;")
        nv.addWidget(brand)
        nv.addWidget(ver)
        nv.addSpacing(12)

        for idx, (icon, label) in enumerate(
            [(FIF.SETTING, "Загальне"), (FIF.SAVE, "Дані та бекап"), (FIF.CERTIFICATE, "Система")]
        ):
            btn = _NavItem(icon, label, nav)
            btn.clicked.connect(lambda i=idx: self._switch_tab(i))
            nv.addWidget(btn)
            self._nav_buttons.append(btn)

        nv.addStretch()
        quit_btn = PushButton(FIF.POWER_BUTTON, "Вийти", nav)
        quit_btn.clicked.connect(self.quit_requested.emit)
        nv.addWidget(quit_btn)
        root.addWidget(nav)

        # Right content area
        right = QWidget(self)
        right.setStyleSheet("background: transparent;")
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 8, 8, 8)
        rv.setSpacing(0)

        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 4, 0)
        top_bar.setSpacing(2)
        top_bar.addStretch()
        min_btn = TransparentToolButton(FIF.MINIMIZE, right)
        min_btn.setFixedSize(32, 30)
        min_btn.setToolTip("Згорнути")
        min_btn.clicked.connect(self.showMinimized)
        top_bar.addWidget(min_btn)
        close_btn = TransparentToolButton(FIF.CLOSE, right)
        close_btn.setFixedSize(32, 30)
        close_btn.setToolTip("Закрити")
        close_btn.setStyleSheet(
            "TransparentToolButton { border-radius: 6px; }"
            "TransparentToolButton:hover { background: #e81123; }"
            "TransparentToolButton:pressed { background: #c50f1f; }"
        )
        close_btn.clicked.connect(self.hide)
        top_bar.addWidget(close_btn)
        rv.addLayout(top_bar)

        self.stack = QStackedWidget(right)
        self.stack.setStyleSheet("background: transparent;")
        self.stack.addWidget(build_general_tab(self))
        self.stack.addWidget(build_data_tab(self))
        self.stack.addWidget(build_system_tab(self))
        rv.addWidget(self.stack, 1)
        root.addWidget(right, 1)

        self._switch_tab(0)

    def _switch_tab(self, idx: int) -> None:
        self.stack.setCurrentIndex(idx)
        accent = themeColor().name()
        dark = isDarkTheme()
        sel_bg = "rgba(255,255,255,14)" if dark else "rgba(0,0,0,10)"
        for i, btn in enumerate(self._nav_buttons):
            if i == idx:
                btn.setStyleSheet(
                    f"_NavItem {{ background: {sel_bg}; border-left: 3px solid {accent}; border-radius: 6px; }}"
                )
                btn.lbl.setStyleSheet("background: transparent; border: none; font-weight: 600;")
            else:
                btn.setStyleSheet("_NavItem { background: transparent; border: none; border-radius: 6px; }")
                btn.lbl.setStyleSheet("background: transparent; border: none; font-weight: 400;")

    def open_window(self, tab_index: int = 0) -> None:
        self.windowEffect.setMicaEffect(self.winId(), isDarkMode=isDarkTheme())
        self.settings = load_settings()
        self.sw_autostart.blockSignals(True)
        self.sw_autostart.setChecked(is_autostart_enabled())
        self.sw_autostart.blockSignals(False)

        self.sw_autoclear.blockSignals(True)
        self.sw_autoclear.setChecked(bool(self.settings.get("auto_clear_clipboard", True)))
        self.sw_autoclear.blockSignals(False)

        use_ntp = bool(self.settings.get("use_ntp_time", False))
        self.sw_ntp.blockSignals(True)
        self.sw_ntp.setChecked(use_ntp)
        self.sw_ntp.blockSignals(False)
        off = get_time_offset()
        self.card_ntp.desc_lbl.setText(f"NTP активний ({off:+.1f} с)" if use_ntp else "Системний час ПК")

        self.sw_show_codes.blockSignals(True)
        self.sw_show_codes.setChecked(bool(self.settings.get("show_codes", True)))
        self.sw_show_codes.blockSignals(False)

        self.sw_hotkey_only.blockSignals(True)
        self.sw_hotkey_only.setChecked(bool(self.settings.get("hotkey_only", False)))
        self.sw_hotkey_only.blockSignals(False)

        cmap = self.settings.get("context_map") if isinstance(self.settings.get("context_map"), dict) else {}
        self.card_ctx.desc_lbl.setText(f"Вивчено зв'язок: {len(cmap)}")

        self.hotkey_recorder.set_hotkey(str(self.settings.get("hotkey") or DEFAULT_HOTKEY))
        self.ed_update_url.setText(str(self.settings.get("update_url") or DEFAULT_UPDATE_URL))

        if is_vault_service_available():
            self.card_sec.desc_lbl.setText("🟢 Служба SYSTEM активна (App-Bound Encryption)")
        else:
            self.card_sec.desc_lbl.setText("🟡 DPAPI + ентропія (dev / portable режим)")

        self._switch_tab(tab_index)
        screen = QApplication.primaryScreen().availableGeometry()
        self.move(
            screen.left() + (screen.width() - self.width()) // 2,
            screen.top() + (screen.height() - self.height()) // 2,
        )
        self.show()
        self.raise_()
        self.activateWindow()

    def apply_hotkey_result(self, hotkey_str: str, ok: bool, error_msg: str = "") -> None:
        self.hotkey_recorder.set_hotkey(hotkey_str)
        if ok:
            self.settings["hotkey"] = hotkey_str
            save_settings(self.settings)
            self._notify(f"Глобальний хоткей: {hotkey_str}")
        else:
            self._notify(error_msg or f"Комбінація {hotkey_str} зайнята іншою програмою", error=True)

    def _track_worker(self, w) -> None:
        self._active_workers.append(w)
        w.finished.connect(lambda wk=w: self._active_workers.remove(wk) if wk in self._active_workers else None)
        w.finished.connect(w.deleteLater)

    def _notify(self, text: str, error: bool = False) -> None:
        fn = InfoBar.error if error else InfoBar.success
        fn(title="", content=text, isClosable=False, position=InfoBarPosition.TOP, duration=2400, parent=self)

    # --- General actions ---
    def _on_autostart_toggled(self, checked: bool) -> None:
        set_autostart(checked, self.script_path)
        self.settings["autostart"] = checked
        save_settings(self.settings)

    def _on_autoclear_toggled(self, checked: bool) -> None:
        self.settings["auto_clear_clipboard"] = checked
        save_settings(self.settings)

    def _on_show_codes_toggled(self, checked: bool) -> None:
        self.settings["show_codes"] = checked
        save_settings(self.settings)
        self.privacy_settings_changed.emit()

    def _on_hotkey_only_toggled(self, checked: bool) -> None:
        self.settings["hotkey_only"] = checked
        save_settings(self.settings)
        self.privacy_settings_changed.emit()
        if checked:
            self._notify("Режим «Тільки по хоткею» увімкнено. Налаштування — через ⚙ у вікні.")
        else:
            self._notify("Звичайний режим трею відновлено")

    def _on_ntp_toggled(self, checked: bool) -> None:
        self.settings["use_ntp_time"] = checked
        save_settings(self.settings)
        if not checked:
            set_time_offset(0.0)
            self.card_ntp.desc_lbl.setText("Системний час ПК")
            self._notify("Використовується системний час ПК")
            return
        w = NtpCheckWorker(self)
        w.checked.connect(self._on_ntp_synced)
        w.failed.connect(lambda err: self._notify(f"NTP недоступний: {err}", error=True))
        self._track_worker(w)
        w.start()

    def _on_ntp_synced(self, offset: float) -> None:
        set_time_offset(offset)
        self.card_ntp.desc_lbl.setText(f"NTP активний ({offset:+.1f} с)")
        self._notify(f"Час NTP синхронізовано ({offset:+.1f} с)")

    def _clear_context_map(self) -> None:
        self.settings["context_map"] = {}
        save_settings(self.settings)
        self.card_ctx.desc_lbl.setText("Вивчено зв'язок: 0")
        self._notify("Пам'ять авто-підбору очищено")

    # --- Data actions ---
    def _merge_imported(self, items: list[dict]) -> tuple[int, int]:
        accounts = load_accounts()
        by_secret = {a.get("secret", ""): a for a in accounts}
        added, updated = 0, 0
        for it in items:
            sec = it.get("secret", "")
            if not sec:
                continue
            if sec in by_secret:
                if it.get("name"):
                    by_secret[sec]["name"] = it["name"]
                if it.get("desc"):
                    by_secret[sec]["desc"] = it["desc"]
                updated += 1
            else:
                accounts.append(it)
                by_secret[sec] = it
                added += 1
        save_accounts(accounts)
        return added, updated

    def _import_qr_screen(self) -> None:
        self.hide()
        def _cap():
            items, err = decode_qr_from_screen()
            self.show()
            self.raise_()
            self.activateWindow()
            if err:
                self._notify(err, error=True)
                return
            a, u = self._merge_imported(items)
            self._notify(f"QR з екрану: додано {a}, оновлено {u}")
        QTimer.singleShot(180, _cap)

    def _import_qr_clip(self) -> None:
        items, err = decode_qr_from_clipboard()
        if err:
            self._notify(err, error=True)
            return
        a, u = self._merge_imported(items)
        self._notify(f"QR з буфера: додано {a}, оновлено {u}")

    def _import_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Імпорт 2FA ключів",
            "",
            "Всі підтримувані (*.sk2fa *.t2fa *.2fas *.json *.csv *.txt *.png *.jpg *.jpeg *.webp *.bmp);;Всі файли (*.*)",
        )
        if not path:
            return
        try:
            try:
                items, source = import_from_file(path)
            except ImportPasswordRequiredError as err:
                dlg = PasswordPrompt("Пароль від файлу", str(err), self)
                if not dlg.exec() or not dlg.password():
                    return
                items, source = import_from_file(path, password=dlg.password())
            if not items:
                self._notify("У файлі не знайдено 2FA ключів", error=True)
                return
            a, u = self._merge_imported(items)
            self._notify(f"{source}: додано {a}, оновлено {u}")
        except Exception as e:
            self._notify(str(e), error=True)

    def _export_all(self) -> None:
        accounts = load_accounts()
        if not accounts:
            self._notify("Немає акаунтів для експорту", error=True)
            return
        dlg = PasswordPrompt("Пароль для бекапу", "Введи пароль шифрування", self)
        if not dlg.exec() or not dlg.password():
            return
        path, _ = QFileDialog.getSaveFileName(self, "Зберегти бекап", "shieldkey_backup.sk2fa", "ShieldKey Backup (*.sk2fa)")
        if not path:
            return
        try:
            export_encrypted_backup(path, accounts, dlg.password())
            self._notify(f"Експортовано: {len(accounts)}")
        except Exception as e:
            self._notify(str(e), error=True)

    def _selective_export(self) -> None:
        accounts = load_accounts()
        if not accounts:
            self._notify("Немає акаунтів для експорту", error=True)
            return
        dlg = SelectiveExportDialog(accounts, self)
        if not dlg.exec():
            return
        chosen = dlg.selected_accounts()
        if not chosen:
            self._notify("Не обрано жодного ключа", error=True)
            return
        fmt = dlg.selected_format()
        try:
            if fmt == "sk2fa":
                pwd = PasswordPrompt("Пароль для бекапу", "Введи пароль шифрування", self)
                if not pwd.exec() or not pwd.password():
                    return
                path, _ = QFileDialog.getSaveFileName(self, "Зберегти бекап", "shieldkey_selected.sk2fa", "ShieldKey Backup (*.sk2fa)")
                if path:
                    export_encrypted_backup(path, chosen, pwd.password())
                    self._notify(f"Експортовано: {len(chosen)} (.sk2fa)")
            elif fmt == "2fas":
                path, _ = QFileDialog.getSaveFileName(self, "Зберегти 2FAS", "shieldkey_selected.2fas", "2FAS (*.2fas)")
                if path:
                    export_2fas_file(path, chosen)
                    self._notify(f"Експортовано: {len(chosen)} (.2fas)")
            else:
                path, _ = QFileDialog.getSaveFileName(self, "Зберегти URI", "shieldkey_selected.txt", "Text (*.txt)")
                if path:
                    export_otpauth_txt(path, chosen)
                    self._notify(f"Експортовано: {len(chosen)} (.txt)")
        except Exception as e:
            self._notify(str(e), error=True)

    # --- System actions ---
    def _set_update_channel(self, url: str, label: str) -> None:
        self.ed_update_url.setText(url)
        self.settings["update_url"] = url
        save_settings(self.settings)
        self._notify(f"Канал оновлень: {label}")

    def _on_update_url_changed(self) -> None:
        self.settings["update_url"] = self.ed_update_url.text().strip() or DEFAULT_UPDATE_URL
        save_settings(self.settings)

    def _check_updates(self) -> None:
        url = self.ed_update_url.text().strip() or DEFAULT_UPDATE_URL
        self.settings["update_url"] = url
        save_settings(self.settings)
        self.upd_btn.setEnabled(False)
        self.upd_btn.setText("...")
        w = UpdateCheckWorker(url, self)
        w.update_available.connect(self._on_update_available)
        w.up_to_date.connect(self._on_up_to_date)
        w.failed.connect(self._on_update_failed)
        self._track_worker(w)
        w.start()

    def _on_update_available(self, info: dict) -> None:
        self.upd_btn.setEnabled(True)
        self.upd_btn.setText("Перевірити")
        remote_ver = info.get("version", "?")
        if info.get("requires_full_setup"):
            self._notify(f"v{remote_ver} потребує повний інсталятор ShieldKey_Quick_Setup.zip", error=True)
            return
        box = MessageBox(
            f"Доступне оновлення v{remote_ver}",
            f"Завантажити та встановити нову версію (поточна: v{APP_VERSION})?",
            self,
        )
        box.yesButton.setText("Оновити")
        box.cancelButton.setText("Пізніше")
        if not box.exec():
            return
        self.upd_btn.setEnabled(False)
        self.upd_btn.setText("Завантаження...")
        dl = UpdateDownloadWorker(info, self)
        dl.staged_ready.connect(self._on_update_staged)
        dl.failed.connect(self._on_update_failed)
        self._track_worker(dl)
        dl.start()

    def _on_update_staged(self, staging_dir: str) -> None:
        try:
            launch_staged_update_swap(staging_dir)
            self.quit_requested.emit()
        except Exception as e:
            self.upd_btn.setEnabled(True)
            self.upd_btn.setText("Перевірити")
            self._notify(str(e), error=True)

    def _on_up_to_date(self) -> None:
        self.upd_btn.setEnabled(True)
        self.upd_btn.setText("Перевірити")
        self._notify(f"У вас актуальна версія (v{APP_VERSION})")

    def _on_update_failed(self, err: str) -> None:
        self.upd_btn.setEnabled(True)
        self.upd_btn.setText("Перевірити")
        self._notify(f"Помилка: {err}", error=True)

    def _open_data_dir(self) -> None:
        os.startfile(DATA_DIR)

    def _launch_uninstaller(self) -> None:
        installer_py = os.path.join(os.path.dirname(os.path.abspath(self.script_path)), "installer_gui.py")
        if not os.path.isfile(installer_py):
            self._notify("Не знайдено installer_gui.py", error=True)
            return
        pythonw = sys.executable
        if pythonw.lower().endswith("python.exe") and os.path.isfile(pythonw[:-10] + "pythonw.exe"):
            pythonw = pythonw[:-10] + "pythonw.exe"
        subprocess.Popen([pythonw, installer_py, "--uninstall"], close_fds=True)

    def hideEvent(self, event) -> None:
        if hasattr(self, "hotkey_recorder") and self.hotkey_recorder.is_recording():
            self.hotkey_recorder.cancel_recording()
        super().hideEvent(event)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton and event.position().y() < 48:
            self._drag_pos = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if self._drag_pos is not None and event.buttons() & Qt.LeftButton:
            self.move(event.globalPosition().toPoint() - self._drag_pos)
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        self._drag_pos = None
        super().mouseReleaseEvent(event)
