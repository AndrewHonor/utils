import math
import os
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFontMetrics, QPainter, QPixmap
from PySide6.QtWidgets import QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from qfluentwidgets import (
    CardWidget,
    FluentIcon as FIF,
    ProgressRing,
    TransparentToolButton,
    isDarkTheme,
    themeColor,
)

from core.icons import get_cached_icon
from core.otp import format_code, generate_totp_for_account, remaining_ms as otp_remaining_ms
from ui.theme import ACCENT, DANGER, SUCCESS, TEXT_MUTED, TEXT_PRIMARY, WARNING, avatar_colors_for

ACCOUNT_MIME = "application/x-shieldkey-account-id"
LEGACY_DEFAULT_ICONS = {"🔑", "🔐"}


class ElidedLabel(QLabel):
    """Label that cleanly elides overflowing text with '...' without stretching parent."""

    def __init__(self, text: str = "", parent=None) -> None:
        super().__init__(text, parent)
        self._full_text = text
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.setMinimumWidth(0)

    def setText(self, text: str) -> None:
        self._full_text = text
        super().setText(text)
        self.update()

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        fm = QFontMetrics(self.font())
        elided = fm.elidedText(self._full_text, Qt.ElideRight, self.width())
        p.setPen(self.palette().color(self.foregroundRole()))
        p.setFont(self.font())
        p.drawText(self.rect(), self.alignment() | Qt.AlignVCenter, elided)
        p.end()


class FluentTimerRing(ProgressRing):
    """Native WinUI 3 ProgressRing configured as a 30-second TOTP countdown."""

    def __init__(self, size: int = 34, parent=None) -> None:
        super().__init__(parent)
        self.setFixedSize(size, size)
        self.setRange(0, 30000)
        self.setValue(30000)
        self.setStrokeWidth(3)
        self.setTextVisible(True)
        self.setFormat("30")
        self.setStyleSheet("font-family: 'Cascadia Mono', 'Consolas'; font-size: 10px; font-weight: 700;")

    def set_remaining_ms(self, ms: int) -> None:
        ms = max(0, min(30000, ms))
        sec = max(1, math.ceil(ms / 1000.0))
        self.setValue(ms)
        self.setFormat(str(sec))
        if sec <= 5:
            color = QColor(DANGER)
        elif sec <= 10:
            color = QColor(WARNING)
        else:
            color = themeColor()
        self.setCustomBarColor(color, color)


class GripHandle(QWidget):
    """Crisp vector 2x3 dot grip handle (WinUI 3 style)."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setFixedSize(14, 24)

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        color = QColor(255, 255, 255, 95) if isDarkTheme() else QColor(0, 0, 0, 95)
        p.setBrush(color)
        p.setPen(Qt.NoPen)
        r = 1.4
        for cx in (4.5, 9.5):
            for cy in (6.5, 12.0, 17.5):
                p.drawEllipse(int(cx - r), int(cy - r), int(r * 2 + 1), int(r * 2 + 1))
        p.end()


class AccountCard(CardWidget):
    clicked_account = Signal(dict, bool)  # account, auto_paste
    qr_requested = Signal(dict)
    edit_requested = Signal(dict)
    pin_toggled = Signal(dict)
    delete_requested = Signal(dict)
    drag_started = Signal(object, int)    # card, global_y
    drag_moved = Signal(object, int)      # card, global_y
    drag_finished = Signal(object)        # card

    def __init__(self, account: dict, manage_mode: bool = False, show_code: bool = True, parent=None) -> None:
        super().__init__(parent)
        self.account = account
        self.manage_mode = manage_mode
        self.show_code = show_code
        self._selected = False
        self._copied = False
        self._dragging = False
        self._drag_press_y = None

        self.setFixedHeight(60)
        self.setBorderRadius(8)
        self.setCursor(Qt.OpenHandCursor if manage_mode else Qt.PointingHandCursor)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 8, 12, 8)
        layout.setSpacing(10)

        # WinUI 3 active left indicator pill
        self.pill = QWidget(self)
        self.pill.setFixedSize(3, 22)
        self.pill.setStyleSheet("background: transparent; border-radius: 1px;")
        layout.addWidget(self.pill)

        # Drag handle in manage mode (crisp vector dots)
        if manage_mode:
            layout.addWidget(GripHandle(self))

        # Avatar / Monogram
        self.avatar = QLabel(self)
        self.avatar.setFixedSize(34, 34)
        self.avatar.setAlignment(Qt.AlignCenter)
        self._setup_avatar()
        layout.addWidget(self.avatar)

        # Name + Group (elided)
        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(1)

        primary_txt = TEXT_PRIMARY if isDarkTheme() else "#111827"
        muted_txt = TEXT_MUTED if isDarkTheme() else "#64748b"

        self.name_lbl = ElidedLabel(account.get("name", "2FA"), self)
        self.name_lbl.setStyleSheet(
            f"color: {primary_txt}; font-family: 'Segoe UI Variable', 'Segoe UI'; "
            f"font-size: 13.5px; font-weight: 600; background: transparent;"
        )

        desc = (account.get("desc") or "").strip()
        grp = account.get("group") or "Загальне"
        sub_text = desc if desc else grp
        pin_mark = "★  " if account.get("pinned") else ""
        self.sub_lbl = ElidedLabel(f"{pin_mark}{sub_text}", self)
        self.sub_lbl.setStyleSheet(
            f"color: {muted_txt}; font-family: 'Segoe UI Variable', 'Segoe UI'; "
            f"font-size: 11px; background: transparent;"
        )

        text_col.addWidget(self.name_lbl)
        text_col.addWidget(self.sub_lbl)
        layout.addLayout(text_col, 1)

        if manage_mode:
            self.qr_btn = TransparentToolButton(FIF.QRCODE, self)
            self.qr_btn.setFixedSize(30, 30)
            self.qr_btn.setToolTip("Показати QR-код")
            self.qr_btn.clicked.connect(lambda: self.qr_requested.emit(self.account))

            pin_icon = FIF.UNPIN if account.get("pinned") else FIF.PIN
            self.pin_btn = TransparentToolButton(pin_icon, self)
            self.pin_btn.setFixedSize(30, 30)
            self.pin_btn.setToolTip("Відкріпити" if account.get("pinned") else "Закріпити в Обране")
            self.pin_btn.clicked.connect(lambda: self.pin_toggled.emit(self.account))

            self.edit_btn = TransparentToolButton(FIF.EDIT, self)
            self.edit_btn.setFixedSize(30, 30)
            self.edit_btn.setToolTip("Редагувати")
            self.edit_btn.clicked.connect(lambda: self.edit_requested.emit(self.account))

            self.del_btn = TransparentToolButton(FIF.DELETE, self)
            self.del_btn.setFixedSize(30, 30)
            self.del_btn.setToolTip("Видалити")
            self.del_btn.clicked.connect(lambda: self.delete_requested.emit(self.account))

            layout.addWidget(self.qr_btn)
            layout.addWidget(self.pin_btn)
            layout.addWidget(self.edit_btn)
            layout.addWidget(self.del_btn)
            self.code_lbl = None
        else:
            self.code_lbl = QLabel("000 000", self)
            self.code_lbl.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.code_lbl.setFixedWidth(112)
            layout.addWidget(self.code_lbl)
            self.update_code(30000)

        self._update_pill()

    def _setup_avatar(self) -> None:
        icon = self.account.get("icon", "").strip()
        name = self.account.get("name", "2FA")
        if not icon or icon in LEGACY_DEFAULT_ICONS:
            cached = get_cached_icon(name)
            if cached:
                icon = cached
        fg, bg = avatar_colors_for(name)
        if icon and os.path.isfile(icon):
            pm = QPixmap(icon).scaled(22, 22, Qt.KeepAspectRatio, Qt.SmoothTransformation)
            self.avatar.setPixmap(pm)
            self.avatar.setStyleSheet(
                "background: rgba(255,255,255,10); border-radius: 8px; border: 1px solid rgba(255,255,255,14);"
            )
        elif icon and icon not in LEGACY_DEFAULT_ICONS:
            self.avatar.setText(icon)
            self.avatar.setStyleSheet("background: rgba(255,255,255,10); border-radius: 8px; font-size: 16px;")
        else:
            clean = name.replace("https://", "").replace("http://", "").strip()
            parts = [w for w in clean.replace("-", " ").replace(".", " ").split() if w]
            initials = "".join(w[0] for w in parts[:2]).upper() if parts else "2F"
            self.avatar.setText(initials)
            self.avatar.setStyleSheet(
                f"background: {bg}; color: {fg}; border: 1px solid {fg}44; "
                f"border-radius: 8px; font-size: 12px; font-weight: 700;"
            )

    def update_code(self, remaining_ms: int) -> None:
        if self._copied or self.code_lbl is None:
            return
        if not self.show_code:
            self.code_lbl.setText("••• •••")
            muted = TEXT_MUTED if isDarkTheme() else "#64748b"
            self.code_lbl.setStyleSheet(
                f"color: {muted}; font-family: 'Cascadia Mono', 'Consolas', monospace; "
                f"font-size: 16px; font-weight: 700; letter-spacing: 1px; background: transparent;"
            )
            return
        code = generate_totp_for_account(self.account)
        self.code_lbl.setText(format_code(code))
        period = int(self.account.get("period") or 30)
        rem = remaining_ms if period == 30 else otp_remaining_ms(period)
        sec = math.ceil(rem / 1000.0)
        default_code_color = TEXT_PRIMARY if isDarkTheme() else "#111827"
        color = DANGER if sec <= 5 else (WARNING if sec <= 10 else default_code_color)
        font_sz = 15 if len(code) > 6 else 17
        self.code_lbl.setStyleSheet(
            f"color: {color}; font-family: 'Cascadia Mono', 'Consolas', monospace; "
            f"font-size: {font_sz}px; font-weight: 700; letter-spacing: 1px; background: transparent;"
        )

    def show_copied_state(self) -> None:
        if self.code_lbl is None:
            return
        self._copied = True
        self.code_lbl.setText("✓ OK")
        self.code_lbl.setStyleSheet(
            f"color: {SUCCESS}; font-family: 'Segoe UI Variable', sans-serif; "
            f"font-size: 14px; font-weight: 700; background: transparent;"
        )
        self._update_pill()

    def set_selected(self, selected: bool) -> None:
        if self._selected != selected:
            self._selected = selected
            self._update_pill()

    def _update_pill(self) -> None:
        if self._copied:
            self.pill.setStyleSheet(f"background: {SUCCESS}; border-radius: 1px;")
        elif self._selected and not self.manage_mode:
            self.pill.setStyleSheet(f"background: {themeColor().name()}; border-radius: 1px;")
        else:
            self.pill.setStyleSheet("background: transparent; border-radius: 1px;")

    def set_dragging_visual(self, active: bool) -> None:
        if active:
            self.setCursor(Qt.ClosedHandCursor)
            self.pill.setStyleSheet(f"background: {themeColor().name()}; border-radius: 1px;")
        else:
            self.setCursor(Qt.OpenHandCursor if self.manage_mode else Qt.PointingHandCursor)
            self._update_pill()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            if self.manage_mode:
                self._drag_press_y = int(event.globalPosition().y())
                self._dragging = False
            else:
                auto_paste = bool(event.modifiers() & Qt.ShiftModifier)
                self.clicked_account.emit(self.account, auto_paste)
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if self.manage_mode and self._drag_press_y is not None and (event.buttons() & Qt.LeftButton):
            gy = int(event.globalPosition().y())
            if not self._dragging and abs(gy - self._drag_press_y) >= 4:
                self._dragging = True
                self.drag_started.emit(self, gy)
            if self._dragging:
                self.drag_moved.emit(self, gy)
                return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        if self.manage_mode and self._dragging:
            self._dragging = False
            self._drag_press_y = None
            self.drag_finished.emit(self)
            return
        self._drag_press_y = None
        super().mouseReleaseEvent(event)
