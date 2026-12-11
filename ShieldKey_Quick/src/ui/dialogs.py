"""Shared WinUI 3 dialogs and HotkeyRecorderWidget for ShieldKey_Quick."""

from __future__ import annotations

from PySide6.QtCore import QEvent, Qt, Signal
from PySide6.QtGui import QKeyEvent, QPixmap
from PySide6.QtWidgets import QHBoxLayout, QLabel, QTreeWidget, QTreeWidgetItem, QWidget

from qfluentwidgets import (
    CaptionLabel,
    ComboBox,
    MessageBoxBase,
    PasswordLineEdit,
    PushButton,
    SubtitleLabel,
    isDarkTheme,
    themeColor,
)

from core.hotkeys import (
    DEFAULT_HOTKEY,
    MOD_ALT,
    MOD_CONTROL,
    MOD_SHIFT,
    MOD_WIN,
    MODIFIER_VKS,
    format_hotkey,
    is_forbidden_hotkey,
    vk_to_name,
)


class SelectiveExportDialog(MessageBoxBase):
    """Tree-based dialog for selective export of 2FA accounts grouped by folder."""

    def __init__(self, accounts: list[dict], parent=None) -> None:
        super().__init__(parent)
        self.titleLabel = SubtitleLabel("Вибірковий експорт", self)
        self.viewLayout.addWidget(self.titleLabel)

        top_bar = QHBoxLayout()
        top_bar.setSpacing(6)
        btn_all = PushButton("Обрати все", self)
        btn_all.setFixedHeight(28)
        btn_all.clicked.connect(lambda: self._set_all(Qt.Checked))
        btn_none = PushButton("Зняти все", self)
        btn_none.setFixedHeight(28)
        btn_none.clicked.connect(lambda: self._set_all(Qt.Unchecked))
        self.fmt_combo = ComboBox(self)
        self.fmt_combo.addItems([".sk2fa (шифрований)", ".2fas (2FAS JSON)", ".txt (otpauth://)"])
        self.fmt_combo.setFixedHeight(28)
        top_bar.addWidget(btn_all)
        top_bar.addWidget(btn_none)
        top_bar.addStretch()
        top_bar.addWidget(self.fmt_combo)
        self.viewLayout.addLayout(top_bar)

        self.tree = QTreeWidget(self)
        self.tree.setHeaderHidden(True)
        self.tree.setMinimumHeight(240)
        self.tree.setStyleSheet(
            "QTreeWidget { background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.12); "
            "border-radius: 8px; padding: 4px; }"
            if isDarkTheme()
            else "QTreeWidget { background: rgba(0,0,0,0.02); border: 1px solid rgba(0,0,0,0.12); "
            "border-radius: 8px; padding: 4px; }"
        )

        grouped: dict[str, list[dict]] = {}
        for acc in accounts:
            g = str(acc.get("group") or "Загальне").strip() or "Загальне"
            grouped.setdefault(g, []).append(acc)

        for grp_name, items in grouped.items():
            grp_item = QTreeWidgetItem(self.tree, [f"{grp_name} ({len(items)})"])
            grp_item.setFlags(grp_item.flags() | Qt.ItemIsUserCheckable | Qt.ItemIsAutoTristate)
            grp_item.setCheckState(0, Qt.Checked)
            for acc in items:
                name = str(acc.get("name") or "2FA")
                desc = str(acc.get("desc") or "").strip()
                label = f"{name} — {desc}" if desc else name
                child = QTreeWidgetItem(grp_item, [label])
                child.setFlags(child.flags() | Qt.ItemIsUserCheckable)
                child.setCheckState(0, Qt.Checked)
                child.setData(0, Qt.UserRole, acc)
            grp_item.setExpanded(True)

        self.viewLayout.addWidget(self.tree)
        self.yesButton.setText("Експортувати")
        self.cancelButton.setText("Скасувати")
        self.widget.setMinimumWidth(420)

    def _set_all(self, state) -> None:
        for i in range(self.tree.topLevelItemCount()):
            self.tree.topLevelItem(i).setCheckState(0, state)

    def selected_accounts(self) -> list[dict]:
        out: list[dict] = []
        for i in range(self.tree.topLevelItemCount()):
            grp = self.tree.topLevelItem(i)
            for j in range(grp.childCount()):
                ch = grp.child(j)
                if ch.checkState(0) == Qt.Checked:
                    acc = ch.data(0, Qt.UserRole)
                    if isinstance(acc, dict):
                        out.append(acc)
        return out

    def selected_format(self) -> str:
        idx = self.fmt_combo.currentIndex()
        return ("sk2fa", "2fas", "txt")[idx if 0 <= idx <= 2 else 0]


class QRDialog(MessageBoxBase):
    """Native WinUI 3 dialog displaying a scannable QR code for a single 2FA account."""

    def __init__(self, account: dict, png_bytes: bytes, parent=None) -> None:
        super().__init__(parent)
        name = str(account.get("name") or "2FA")
        desc = str(account.get("desc") or "").strip()
        self.titleLabel = SubtitleLabel(name, self)
        self.viewLayout.addWidget(self.titleLabel)
        if desc:
            self.viewLayout.addWidget(CaptionLabel(desc, self))

        qr_wrap = QLabel(self)
        qr_wrap.setAlignment(Qt.AlignCenter)
        qr_wrap.setStyleSheet("background: #FFFFFF; border-radius: 12px; padding: 14px;")
        pm = QPixmap()
        pm.loadFromData(png_bytes, "PNG")
        qr_wrap.setPixmap(pm)
        self.viewLayout.addWidget(qr_wrap, 0, Qt.AlignCenter)

        self.viewLayout.addWidget(CaptionLabel("Відскануйте камерою телефону (Google Auth / 2FAS / Aegis)", self))
        self.yesButton.setText("Закрити")
        self.cancelButton.hide()
        self.widget.setMinimumWidth(320)


class PasswordPrompt(MessageBoxBase):
    """Native WinUI 3 password prompt dialog."""

    def __init__(self, title: str, placeholder: str, parent=None) -> None:
        super().__init__(parent)
        self.titleLabel = SubtitleLabel(title, self)
        self.pwd_in = PasswordLineEdit(self)
        self.pwd_in.setPlaceholderText(placeholder)
        self.viewLayout.addWidget(self.titleLabel)
        self.viewLayout.addWidget(self.pwd_in)
        self.yesButton.setText("OK")
        self.cancelButton.setText("Скасувати")
        self.widget.setMinimumWidth(320)

    def password(self) -> str:
        return self.pwd_in.text()


class HotkeyRecorderWidget(QWidget):
    """WinUI 3 styled keycap hotkey recorder supporting any keyboard layout."""

    hotkey_captured = Signal(str)
    recording_changed = Signal(bool)
    validation_error = Signal(str)

    def __init__(self, hotkey_str: str = DEFAULT_HOTKEY, parent=None) -> None:
        super().__init__(parent)
        self._hotkey: str = hotkey_str or DEFAULT_HOTKEY
        self._recording: bool = False
        self._preview_mods: list[str] = []
        self.setFocusPolicy(Qt.StrongFocus)
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedHeight(34)

        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(8, 3, 8, 3)
        self._layout.setSpacing(5)
        self._render()

    def hotkey(self) -> str:
        return self._hotkey

    def set_hotkey(self, hotkey_str: str) -> None:
        self._hotkey = hotkey_str or DEFAULT_HOTKEY
        self._recording = False
        self._preview_mods = []
        self._render()

    def is_recording(self) -> bool:
        return self._recording

    def start_recording(self) -> None:
        if self._recording:
            return
        self._recording = True
        self._preview_mods = []
        self.setFocus(Qt.MouseFocusReason)
        self.recording_changed.emit(True)
        self._render()

    def cancel_recording(self) -> None:
        if not self._recording:
            return
        self._recording = False
        self._preview_mods = []
        self.recording_changed.emit(False)
        self._render()

    def _clear_layout(self) -> None:
        while self._layout.count():
            item = self._layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()

    def _render(self) -> None:
        self._clear_layout()
        dark = isDarkTheme()
        accent = themeColor().name()
        if self._recording:
            bg = "rgba(255, 255, 255, 0.08)" if dark else "rgba(0, 0, 0, 0.04)"
            border = f"1.5px solid {accent}"
        else:
            bg = "rgba(255, 255, 255, 0.05)" if dark else "rgba(0, 0, 0, 0.03)"
            border = "1px solid rgba(255, 255, 255, 0.14)" if dark else "1px solid rgba(0, 0, 0, 0.14)"
        self.setStyleSheet(f"HotkeyRecorderWidget {{ background: {bg}; border: {border}; border-radius: 7px; }}")

        key_bg = "rgba(255, 255, 255, 0.12)" if dark else "rgba(255, 255, 255, 0.92)"
        key_fg = "#FFFFFF" if dark else "#1A1A1A"
        key_border = "rgba(255, 255, 255, 0.22)" if dark else "rgba(0, 0, 0, 0.18)"
        plus_fg = "rgba(255, 255, 255, 0.55)" if dark else "rgba(0, 0, 0, 0.45)"

        if self._recording:
            if self._preview_mods:
                tokens = self._preview_mods + ["..."]
            else:
                hint = QLabel("Натисніть комбінацію... (Esc)")
                hint.setStyleSheet(f"color: {accent}; font-size: 12px; background: transparent; border: none;")
                self._layout.addWidget(hint)
                return
        else:
            tokens = [t.strip() for t in self._hotkey.split("+") if t.strip()]

        for idx, tok in enumerate(tokens):
            if idx > 0:
                plus = QLabel("+")
                plus.setStyleSheet(
                    f"color: {plus_fg}; font-size: 11px; font-weight: 600; background: transparent; border: none;"
                )
                self._layout.addWidget(plus)
            cap = QLabel(tok)
            cap.setAlignment(Qt.AlignCenter)
            cap.setStyleSheet(
                f"background: {key_bg}; color: {key_fg}; border: 1px solid {key_border}; "
                f"border-bottom: 2px solid {key_border}; border-radius: 5px; "
                f"padding: 2px 7px; font-size: 11px; font-weight: 600;"
            )
            self._layout.addWidget(cap)

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            if self._recording:
                self.cancel_recording()
            else:
                self.start_recording()
            event.accept()
            return
        super().mousePressEvent(event)

    def focusOutEvent(self, event) -> None:
        if self._recording:
            self.cancel_recording()
        super().focusOutEvent(event)

    def event(self, e) -> bool:
        if self._recording and e.type() == QEvent.KeyPress:
            self.keyPressEvent(e)
            return True
        return super().event(e)

    def _extract_mods(self, qt_mods) -> tuple[int, list[str]]:
        win_mods = 0
        names: list[str] = []
        if qt_mods & Qt.ControlModifier:
            win_mods |= MOD_CONTROL
            names.append("Ctrl")
        if qt_mods & Qt.AltModifier:
            win_mods |= MOD_ALT
            names.append("Alt")
        if qt_mods & Qt.ShiftModifier:
            win_mods |= MOD_SHIFT
            names.append("Shift")
        if qt_mods & Qt.MetaModifier:
            win_mods |= MOD_WIN
            names.append("Win")
        return win_mods, names

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if not self._recording:
            super().keyPressEvent(event)
            return
        event.accept()
        if event.key() == Qt.Key_Escape:
            self.cancel_recording()
            return
        win_mods, mod_names = self._extract_mods(event.modifiers())
        vk = int(event.nativeVirtualKey())
        if vk in MODIFIER_VKS or vk == 0:
            self._preview_mods = mod_names
            self._render()
            return
        if win_mods == 0:
            self.validation_error.emit("Використовуйте хоча б один модифікатор (Ctrl, Alt, Shift або Win)")
            return
        if vk_to_name(vk) is None:
            self.validation_error.emit("Ця клавіша не підтримується для глобального хоткею")
            return
        if is_forbidden_hotkey(win_mods, vk):
            self.validation_error.emit("Ця системна комбінація заборонена")
            return
        new_hotkey = format_hotkey(win_mods, vk)
        self._recording = False
        self._preview_mods = []
        self.recording_changed.emit(False)
        self.hotkey_captured.emit(new_hotkey)

    def keyReleaseEvent(self, event: QKeyEvent) -> None:
        if self._recording:
            _, mod_names = self._extract_mods(event.modifiers())
            self._preview_mods = mod_names
            self._render()
            event.accept()
            return
        super().keyReleaseEvent(event)
