import gc
import os
import subprocess
import sys
import uuid
from PySide6.QtCore import QEasingCurve, QEvent, QParallelAnimationGroup, QPropertyAnimation, QRect, Qt, QTimer, Signal
from PySide6.QtGui import QIcon, QKeyEvent, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from qframelesswindow import FramelessWindow
from qfluentwidgets import (
    BodyLabel,
    CaptionLabel,
    CheckBox,
    ComboBox,
    EditableComboBox,
    FluentIcon as FIF,
    InfoBar,
    InfoBarPosition,
    LineEdit,
    MessageBox,
    MessageBoxBase,
    PasswordLineEdit,
    Pivot,
    PrimaryPushButton,
    PushButton,
    SearchLineEdit,
    SmoothScrollArea,
    SubtitleLabel,
    SwitchButton,
    TransparentToolButton,
    isDarkTheme,
    themeColor,
)

from core.context import capture_foreground_context, find_best_account, learn_context_association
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
from core.icons import IconFetchWorker, IconSearchWorker, get_cached_icon
from core.importers import (
    ImportPasswordRequiredError,
    build_otpauth_uri,
    decode_qr_from_clipboard,
    decode_qr_from_file,
    decode_qr_from_screen,
    export_2fas_file,
    export_otpauth_txt,
    generate_qr_png_bytes,
    import_from_file,
    parse_2fas_file,
    parse_qr_payload,
)
from core.ntp import DRIFT_WARN_SECONDS, NtpCheckWorker
from core.otp import (
    format_code,
    generate_totp,
    generate_totp_for_account,
    is_valid_secret,
    normalize_secret,
    remaining_ms,
    set_time_offset,
)
from core.storage import (
    StorageCorruptedError,
    export_encrypted_backup,
    import_encrypted_backup,
    load_accounts,
    load_settings,
    save_accounts,
    save_settings,
)
from core.updater import (
    APP_VERSION,
    DEFAULT_UPDATE_URL,
    GITHUB_UPDATE_URL,
    UpdateCheckWorker,
    UpdateDownloadWorker,
    launch_staged_update_swap,
)
from core.win_utils import is_autostart_enabled, send_ctrl_v, send_unicode_text, set_autostart, set_clipboard_secret
from ui.widgets import AccountCard, FluentTimerRing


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


class HorizontalWheelScrollArea(QScrollArea):
    """Frameless horizontal scroll area that scrolls left/right with mouse wheel."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWidgetResizable(True)
        self.setFrameShape(QScrollArea.NoFrame)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setStyleSheet("background: transparent; border: none;")
        self.setFixedHeight(40)

    def wheelEvent(self, event) -> None:
        delta = event.angleDelta().y() or event.angleDelta().x()
        if delta:
            bar = self.horizontalScrollBar()
            bar.setValue(bar.value() - int(delta * 0.6))
            event.accept()
            return
        super().wheelEvent(event)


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
        self.setFixedHeight(36)

        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(10, 4, 10, 4)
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
                plus.setStyleSheet(f"color: {plus_fg}; font-size: 11px; font-weight: 600; background: transparent; border: none;")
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


class PaletteWindow(FramelessWindow):
    quit_requested = Signal()
    hotkey_recording_changed = Signal(bool)
    hotkey_change_requested = Signal(str)

    def __init__(self, script_path: str) -> None:
        super().__init__()
        self.script_path = script_path
        self.setWindowFlags(self.windowFlags() | Qt.WindowStaysOnTopHint | Qt.Tool)
        self.titleBar.hide()
        self.setAcceptDrops(True)
        self.setFixedWidth(480)

        # Native Windows 11 Mica effect matching system Light/Dark theme
        self.setStyleSheet("PaletteWindow { background: transparent; }")
        self.windowEffect.setMicaEffect(self.winId(), isDarkMode=isDarkTheme())

        self.accounts: list[dict] = []
        self.filtered_accounts: list[dict] = []
        self.cards: list[AccountCard] = []
        self.selected_idx: int = 0
        self.active_group: str = ""
        self.groups_list: list[str] = []
        self.manage_mode: bool = False
        self.editing_id: str | None = None
        self.settings: dict = load_settings()
        self._last_copied_code: str = ""
        self._drag_pos = None
        self._drag_card: AccountCard | None = None
        self._drag_placeholder: QWidget | None = None
        self._drag_offset_y: int = 0
        self._drag_slot_idx: int = -1
        self._active_workers: list = []
        self._ed_icon_value: str = ""
        self._ed_icon_manual: bool = False
        self._ed_digits: int = 6
        self._ed_period: int = 30
        self._ed_algorithm: str = "SHA1"
        self._opened_standalone: bool = False
        self._anim_group: QParallelAnimationGroup | None = None
        self._is_hiding: bool = False
        self._suspend_purge: bool = False
        self._current_ctx: dict = {}
        self._matched_account_id: str | None = None

        self._build_ui()

        self.icon_debounce = QTimer(self)
        self.icon_debounce.setSingleShot(True)
        self.icon_debounce.timeout.connect(self._auto_fetch_icon)

        self.tick_timer = QTimer(self)
        self.tick_timer.timeout.connect(self._tick)

        self.clip_clear_timer = QTimer(self)
        self.clip_clear_timer.setSingleShot(True)
        self.clip_clear_timer.timeout.connect(self._clear_clipboard_if_unchanged)

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self.stack = QStackedWidget(self)
        self.stack.setStyleSheet("background: transparent;")
        outer.addWidget(self.stack)

        self._build_list_page()
        self._build_editor_page()
        self._build_settings_page()

    # ---------------- PAGE 0: QUICK MODE + MANAGE MODE ----------------
    def _build_list_page(self) -> None:
        page = QWidget()
        page.setStyleSheet("background: transparent;")
        vbox = QVBoxLayout(page)
        vbox.setContentsMargins(16, 14, 16, 12)
        vbox.setSpacing(10)

        # --- Mode 1: Quick Minimal Header ---
        self.quick_header = QWidget()
        qh = QHBoxLayout(self.quick_header)
        qh.setContentsMargins(0, 0, 0, 0)
        qh.setSpacing(10)

        self.search_in = SearchLineEdit()
        self.search_in.setPlaceholderText("Пошук сервісу...")
        self.search_in.textChanged.connect(self._on_search_changed)
        self.search_in.installEventFilter(self)
        qh.addWidget(self.search_in, 1)

        self.ring_timer = FluentTimerRing(34)
        qh.addWidget(self.ring_timer)

        self.mode_btn = TransparentToolButton(FIF.EDIT)
        self.mode_btn.setFixedSize(34, 34)
        self.mode_btn.setToolTip("Режим керування")
        self.mode_btn.clicked.connect(lambda: self.set_manage_mode(True))
        qh.addWidget(self.mode_btn)

        vbox.addWidget(self.quick_header)

        # --- Mode 2: Full Manage Header ---
        self.manage_header = QWidget()
        mh = QHBoxLayout(self.manage_header)
        mh.setContentsMargins(0, 0, 0, 0)
        mh.setSpacing(8)

        m_title = SubtitleLabel("Керування")
        mh.addWidget(m_title)
        mh.addStretch()

        add_btn = PrimaryPushButton(FIF.ADD, "Додати")
        add_btn.clicked.connect(lambda: self.open_editor(None, standalone=False))
        mh.addWidget(add_btn)

        done_btn = PushButton(FIF.ACCEPT, "Готово")
        done_btn.clicked.connect(lambda: self.set_manage_mode(False))
        mh.addWidget(done_btn)

        self.manage_header.setVisible(False)
        vbox.addWidget(self.manage_header)

        # --- Native WinUI 3 Pivot for Groups (scrollable with mouse wheel) ---
        self.pivot_scroll = HorizontalWheelScrollArea()
        self.pivot = Pivot()
        self.pivot.setStyleSheet("background: transparent;")
        self.pivot_scroll.setWidget(self.pivot)
        vbox.addWidget(self.pivot_scroll)

        # --- Smooth Scroll Area for Account Cards (fixed height for exactly 5 cards) ---
        self.list_scroll = SmoothScrollArea()
        self.list_scroll.setWidgetResizable(True)
        self.list_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list_scroll.setFixedHeight(336)
        self.list_scroll.setStyleSheet("background: transparent; border: none;")

        self.list_content = QWidget()
        self.list_content.setStyleSheet("background: transparent;")
        self.list_layout = QVBoxLayout(self.list_content)
        self.list_layout.setContentsMargins(0, 2, 10, 2)
        self.list_layout.setSpacing(6)
        self.list_scroll.setWidget(self.list_content)
        vbox.addWidget(self.list_scroll, 1)

        # Footer hint
        self.footer_lbl = CaptionLabel()
        self._reset_footer_hint()
        vbox.addWidget(self.footer_lbl)

        self.stack.addWidget(page)

    # ---------------- PAGE 1: ADD / EDIT ACCOUNT ----------------
    def _build_editor_page(self) -> None:
        page = QWidget()
        page.setStyleSheet("background: transparent;")
        vbox = QVBoxLayout(page)
        vbox.setContentsMargins(16, 14, 16, 14)
        vbox.setSpacing(10)

        hdr = QHBoxLayout()
        self.ed_back_btn = TransparentToolButton(FIF.RETURN)
        self.ed_back_btn.setFixedSize(32, 32)
        self.ed_back_btn.setToolTip("Назад")
        self.ed_back_btn.clicked.connect(self.show_list_page)
        self.ed_title = SubtitleLabel("Новий 2FA ключ")
        self.ed_close_btn = TransparentToolButton(FIF.CLOSE)
        self.ed_close_btn.setFixedSize(32, 32)
        self.ed_close_btn.setToolTip("Закрити")
        self.ed_close_btn.clicked.connect(self.hide)
        hdr.addWidget(self.ed_back_btn)
        hdr.addWidget(self.ed_title)
        hdr.addStretch()
        hdr.addWidget(self.ed_close_btn)
        vbox.addLayout(hdr)

        # Top identity row: Icon Preview (40x40) + Name input
        id_row = QHBoxLayout()
        id_row.setSpacing(10)

        self.ed_icon_preview = QLabel("2F")
        self.ed_icon_preview.setFixedSize(40, 40)
        self.ed_icon_preview.setAlignment(Qt.AlignCenter)
        self.ed_icon_preview.setStyleSheet(
            "background: rgba(255,255,255,10); border-radius: 9px; "
            "border: 1px solid rgba(255,255,255,18); font-size: 14px; font-weight: 700;"
        )
        id_row.addWidget(self.ed_icon_preview)

        self.ed_name = LineEdit()
        self.ed_name.setPlaceholderText("Назва сервісу або сайт (напр. GitHub, opnsense.org)")
        self.ed_name.textChanged.connect(self._on_ed_name_changed)
        id_row.addWidget(self.ed_name, 1)
        vbox.addLayout(id_row)

        # Dedicated icon actions row (never overlaps name input)
        ico_bar = QHBoxLayout()
        ico_bar.setContentsMargins(0, 0, 0, 0)
        ico_bar.setSpacing(8)
        self.ed_fetch_btn = PushButton(FIF.GLOBE, "Знайти іконку")
        self.ed_fetch_btn.setFixedHeight(28)
        self.ed_fetch_btn.clicked.connect(self._manual_fetch_icon)
        pick_ico = PushButton(FIF.PHOTO, "Файл")
        pick_ico.setFixedHeight(28)
        pick_ico.clicked.connect(self._pick_icon)
        clear_ico = TransparentToolButton(FIF.CLOSE)
        clear_ico.setFixedSize(28, 28)
        clear_ico.setToolTip("Скинути на монограму")
        clear_ico.clicked.connect(self._clear_icon)
        ico_bar.addWidget(self.ed_fetch_btn)
        ico_bar.addWidget(pick_ico)
        ico_bar.addWidget(clear_ico)
        ico_bar.addStretch()
        vbox.addLayout(ico_bar)

        # Icon search candidates bar (hidden until user clicks "Знайти іконку")
        self.ed_icon_choices_wrap = QWidget()
        self.ed_icon_choices_layout = QHBoxLayout(self.ed_icon_choices_wrap)
        self.ed_icon_choices_layout.setContentsMargins(0, 2, 0, 2)
        self.ed_icon_choices_layout.setSpacing(6)
        self.ed_icon_choices_wrap.setVisible(False)
        vbox.addWidget(self.ed_icon_choices_wrap)

        # Description / Account email input
        self.ed_desc = LineEdit()
        self.ed_desc.setPlaceholderText("Опис / акаунт (напр. email або логін)")
        vbox.addWidget(self.ed_desc)

        # Secret input + live validation preview
        self.ed_secret = LineEdit()
        self.ed_secret.setPlaceholderText("Секретний ключ (Base32) або otpauth://")
        self.ed_secret.textChanged.connect(self._on_ed_secret_changed)
        vbox.addWidget(self.ed_secret)

        self.ed_secret_preview = CaptionLabel("")
        self.ed_secret_preview.setVisible(False)
        vbox.addWidget(self.ed_secret_preview)

        # Group selector (EditableComboBox) + Pin
        meta = QHBoxLayout()
        meta.setSpacing(10)
        self.ed_group = EditableComboBox()
        self.ed_group.setPlaceholderText("Група")
        meta.addWidget(self.ed_group, 1)
        self.ed_pinned = CheckBox("В Обране")
        meta.addWidget(self.ed_pinned)
        vbox.addLayout(meta)

        # Quick import buttons
        imp_row = QHBoxLayout()
        imp_row.setSpacing(8)
        scr_btn = PushButton(FIF.QRCODE, "QR з екрану")
        scr_btn.setToolTip("Знайти QR-код прямо на екрані та заповнити поля")
        scr_btn.clicked.connect(self._scan_screen)
        clip_btn = PushButton(FIF.PASTE, "QR з буфера")
        clip_btn.clicked.connect(self._scan_clipboard)
        f2_btn = PushButton(FIF.FOLDER, "Файл...")
        f2_btn.setToolTip("Імпорт із 2FAS, Aegis, Bitwarden, KeePassXC, Ente або QR-файлу")
        f2_btn.clicked.connect(self._import_2fas)
        imp_row.addWidget(scr_btn)
        imp_row.addWidget(clip_btn)
        imp_row.addWidget(f2_btn)
        vbox.addLayout(imp_row)

        vbox.addStretch()

        act_row = QHBoxLayout()
        act_row.setSpacing(8)
        self.ed_delete_btn = PushButton(FIF.DELETE, "Видалити")
        self.ed_delete_btn.clicked.connect(self._delete_current)
        self.ed_save_btn = PrimaryPushButton(FIF.SAVE, "Зберегти")
        self.ed_save_btn.clicked.connect(self._save_editor)
        act_row.addWidget(self.ed_delete_btn)
        act_row.addStretch()
        act_row.addWidget(self.ed_save_btn)
        vbox.addLayout(act_row)

        self.stack.addWidget(page)

    # ---------------- PAGE 2: SETTINGS & BACKUP ----------------
    def _build_settings_page(self) -> None:
        page = QWidget()
        page.setStyleSheet("background: transparent;")
        vbox = QVBoxLayout(page)
        vbox.setContentsMargins(16, 14, 16, 14)
        vbox.setSpacing(12)

        hdr = QHBoxLayout()
        title = SubtitleLabel("Налаштування та Імпорт")
        close_btn = TransparentToolButton(FIF.CLOSE)
        close_btn.setFixedSize(32, 32)
        close_btn.setToolTip("Закрити")
        close_btn.clicked.connect(self.hide)
        hdr.addWidget(title)
        hdr.addStretch()
        hdr.addWidget(close_btn)
        vbox.addLayout(hdr)

        # Autostart row
        r1 = QHBoxLayout()
        r1.addWidget(BodyLabel("Запускати разом із Windows"))
        r1.addStretch()
        self.sw_autostart = SwitchButton()
        self.sw_autostart.checkedChanged.connect(self._on_autostart_toggled)
        r1.addWidget(self.sw_autostart)
        vbox.addLayout(r1)

        # Auto-clear clipboard row
        r2 = QHBoxLayout()
        r2.addWidget(BodyLabel("Очищати буфер через 30 сек"))
        r2.addStretch()
        self.sw_autoclear = SwitchButton()
        self.sw_autoclear.checkedChanged.connect(self._on_autoclear_toggled)
        r2.addWidget(self.sw_autoclear)
        vbox.addLayout(r2)

        # NTP internet time row
        r_ntp = QHBoxLayout()
        r_ntp.addWidget(BodyLabel("Точний час з інтернету (NTP)"))
        r_ntp.addStretch()
        self.sw_ntp = SwitchButton()
        self.sw_ntp.checkedChanged.connect(self._on_ntp_toggled)
        r_ntp.addWidget(self.sw_ntp)
        vbox.addLayout(r_ntp)

        # Global hotkey recorder row
        r3 = QHBoxLayout()
        r3.setSpacing(6)
        r3.addWidget(BodyLabel("Глобальний хоткей"))
        r3.addStretch()
        self.hotkey_recorder = HotkeyRecorderWidget(
            str(self.settings.get("hotkey") or DEFAULT_HOTKEY), self
        )
        self.hotkey_recorder.recording_changed.connect(self.hotkey_recording_changed.emit)
        self.hotkey_recorder.hotkey_captured.connect(self.hotkey_change_requested.emit)
        self.hotkey_recorder.validation_error.connect(lambda msg: self._notify(msg, error=True))
        r3.addWidget(self.hotkey_recorder)

        self.hotkey_reset_btn = TransparentToolButton(FIF.SYNC)
        self.hotkey_reset_btn.setFixedSize(32, 32)
        self.hotkey_reset_btn.setToolTip(f"Скинути на {DEFAULT_HOTKEY}")
        self.hotkey_reset_btn.clicked.connect(lambda: self.hotkey_change_requested.emit(DEFAULT_HOTKEY))
        r3.addWidget(self.hotkey_reset_btn)
        vbox.addLayout(r3)

        vbox.addWidget(CaptionLabel("Клікніть по клавішах вище, щоб задати нову комбінацію"))

        vbox.addSpacing(4)
        vbox.addWidget(BodyLabel("Імпорт (Google Auth, 2FAS, Aegis, Bitwarden, KeePassXC, Ente)"))

        imp_row = QHBoxLayout()
        imp_row.setSpacing(8)
        imp_scr_btn = PushButton(FIF.QRCODE, "QR з екрану")
        imp_scr_btn.clicked.connect(self._import_qr_screen_from_settings)
        imp_clip_btn = PushButton(FIF.PASTE, "QR з буфера")
        imp_clip_btn.clicked.connect(self._import_qr_clip_from_settings)
        imp_file_btn = PushButton(FIF.FOLDER, "Імпорт файлу...")
        imp_file_btn.clicked.connect(self._import_backup)
        imp_row.addWidget(imp_scr_btn)
        imp_row.addWidget(imp_clip_btn)
        imp_row.addWidget(imp_file_btn)
        vbox.addLayout(imp_row)

        vbox.addSpacing(4)
        vbox.addWidget(BodyLabel("Резервне копіювання"))

        exp_row = QHBoxLayout()
        exp_row.setSpacing(8)
        exp_btn = PushButton(FIF.SAVE, "Експорт усіх (.sk2fa)")
        exp_btn.clicked.connect(self._export_backup)
        sel_exp_btn = PushButton(FIF.CHECKBOX, "Вибірковий...")
        sel_exp_btn.setToolTip("Обрати конкретні групи або ключі для експорту")
        sel_exp_btn.clicked.connect(self._selective_export)
        exp_row.addWidget(exp_btn, 1)
        exp_row.addWidget(sel_exp_btn)
        vbox.addLayout(exp_row)

        vbox.addSpacing(4)
        upd_hdr = QHBoxLayout()
        upd_hdr.addWidget(BodyLabel(f"Оновлення (поточна версія: v{APP_VERSION})"))
        upd_hdr.addStretch()
        btn_gh = PushButton("GitHub")
        btn_gh.setFixedHeight(26)
        btn_gh.setToolTip("Скинути URL оновлень на GitHub")
        btn_gh.clicked.connect(lambda: self._set_update_channel(GITHUB_UPDATE_URL, "GitHub"))
        upd_hdr.addWidget(btn_gh)
        vbox.addLayout(upd_hdr)

        upd_row = QHBoxLayout()
        upd_row.setSpacing(8)
        self.ed_update_url = LineEdit()
        self.ed_update_url.setPlaceholderText(DEFAULT_UPDATE_URL)
        self.ed_update_url.editingFinished.connect(self._on_update_url_changed)
        self.upd_btn = PushButton(FIF.SYNC, "Перевірити")
        self.upd_btn.clicked.connect(self._check_updates)
        upd_row.addWidget(self.ed_update_url, 1)
        upd_row.addWidget(self.upd_btn)
        vbox.addLayout(upd_row)

        vbox.addStretch()

        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(8)
        uninstall_btn = PushButton(FIF.DELETE, "Видалити програму...")
        uninstall_btn.clicked.connect(self._launch_uninstaller)
        quit_btn = PushButton(FIF.POWER_BUTTON, "Вийти")
        quit_btn.clicked.connect(self.quit_requested.emit)
        bottom_row.addWidget(uninstall_btn, 1)
        bottom_row.addWidget(quit_btn)
        vbox.addLayout(bottom_row)

        self.stack.addWidget(page)

    # ---------------- MODE SWITCHING ----------------
    def set_manage_mode(self, enabled: bool) -> None:
        self.manage_mode = enabled
        self.quick_header.setVisible(not enabled)
        self.manage_header.setVisible(enabled)
        if enabled:
            self.search_in.clear()
        self._rebuild_pivot()
        self._rebuild_list()
        self._adjust_window_height()
        self._reset_footer_hint()
        if not enabled:
            self.search_in.setFocus()

    def _purge_secrets_from_memory(self) -> None:
        """Clear decrypted accounts and card widgets from RAM when the window is hidden."""
        self.accounts.clear()
        self.filtered_accounts.clear()
        for card in self.cards:
            card.setParent(None)
            card.deleteLater()
        self.cards.clear()
        gc.collect()

    def apply_hotkey_result(self, hotkey_str: str, ok: bool, error_msg: str = "") -> None:
        """Called by main.py after attempting RegisterHotKey for a new hotkey."""
        self.hotkey_recorder.set_hotkey(hotkey_str)
        if ok:
            self.settings["hotkey"] = hotkey_str
            save_settings(self.settings)
            self._notify(f"Глобальний хоткей: {hotkey_str}")
        else:
            self._notify(error_msg or f"Комбінація {hotkey_str} зайнята іншою програмою", error=True)

    def _load_accounts_safe(self) -> bool:
        try:
            self.accounts = load_accounts()
            return True
        except StorageCorruptedError as e:
            self.accounts = []
            self._notify(str(e), error=True)
            return True

    def _save_accounts_safe(self) -> bool:
        try:
            save_accounts(self.accounts)
            return True
        except Exception as e:
            self._notify(f"Помилка збереження: {e}", error=True)
            return False

    def _track_worker(self, worker) -> None:
        self._active_workers.append(worker)
        worker.finished.connect(lambda w=worker: self._active_workers.remove(w) if w in self._active_workers else None)
        worker.finished.connect(worker.deleteLater)

    # ---------------- LIFECYCLE ----------------
    def show_palette(self, manage: bool = False) -> None:
        self._current_ctx = capture_foreground_context() if not manage else {}
        if not self._load_accounts_safe():
            return
        self.settings = load_settings()
        matched = find_best_account(self.accounts, self._current_ctx, self.settings) if not manage else None
        self._matched_account_id = matched.get("id") if matched else None
        self.stack.setCurrentIndex(0)
        self.manage_mode = manage
        self.quick_header.setVisible(not manage)
        self.manage_header.setVisible(manage)
        self.search_in.clear()
        self.selected_idx = 0
        self._rebuild_pivot()
        self._rebuild_list()
        self._reset_footer_hint()
        self._tick()
        self.tick_timer.start(100)

        self._is_hiding = False
        if self._anim_group is not None:
            self._anim_group.stop()

        target_h = self._target_height()
        screen = QApplication.primaryScreen().availableGeometry()
        x = screen.left() + (screen.width() - self.width()) // 2
        y = screen.top() + max(60, int((screen.height() - target_h) * 0.28))

        if manage:
            self.setFixedHeight(target_h)
            self.move(x, y)
            self.setWindowOpacity(1.0)
            self.show()
            self.raise_()
            self.activateWindow()
            return

        # CRT Power-On animation (Quick Mode only)
        self.setMinimumHeight(0)
        self.setMaximumHeight(16777215)
        start_rect = QRect(x, y + target_h // 2 - 2, self.width(), 4)
        end_rect = QRect(x, y, self.width(), target_h)

        self.setGeometry(start_rect)
        self.setWindowOpacity(0.35)
        self.show()
        self.raise_()
        self.activateWindow()

        anim_geo = QPropertyAnimation(self, b"geometry")
        anim_geo.setDuration(200)
        anim_geo.setStartValue(start_rect)
        anim_geo.setEndValue(end_rect)
        anim_geo.setEasingCurve(QEasingCurve.OutExpo)

        anim_op = QPropertyAnimation(self, b"windowOpacity")
        anim_op.setDuration(180)
        anim_op.setStartValue(0.35)
        anim_op.setEndValue(1.0)
        anim_op.setEasingCurve(QEasingCurve.OutCubic)

        grp = QParallelAnimationGroup(self)
        grp.addAnimation(anim_geo)
        grp.addAnimation(anim_op)
        grp.finished.connect(lambda: self.setFixedHeight(target_h))
        self._anim_group = grp
        grp.start()
        self.search_in.setFocus()

    def hide_animated(self, on_done=None) -> None:
        """CRT Power-Off animation (only in Quick Mode; instant in editor/manage)."""
        if not self.isVisible() or self._is_hiding:
            if on_done:
                on_done()
            return

        if self.stack.currentIndex() != 0 or self.manage_mode:
            self.hide()
            if on_done:
                on_done()
            return

        self._is_hiding = True
        if self._anim_group is not None:
            self._anim_group.stop()

        cur = self.geometry()
        end_rect = QRect(cur.x(), cur.y() + cur.height() // 2 - 2, cur.width(), 4)

        self.setMinimumHeight(0)
        self.setMaximumHeight(16777215)

        anim_geo = QPropertyAnimation(self, b"geometry")
        anim_geo.setDuration(160)
        anim_geo.setStartValue(cur)
        anim_geo.setEndValue(end_rect)
        anim_geo.setEasingCurve(QEasingCurve.InCubic)

        anim_op = QPropertyAnimation(self, b"windowOpacity")
        anim_op.setDuration(150)
        anim_op.setStartValue(self.windowOpacity())
        anim_op.setEndValue(0.0)
        anim_op.setEasingCurve(QEasingCurve.InQuad)

        grp = QParallelAnimationGroup(self)
        grp.addAnimation(anim_geo)
        grp.addAnimation(anim_op)

        def _finish():
            self.hide()
            self.setWindowOpacity(1.0)
            self._is_hiding = False
            if on_done:
                on_done()

        grp.finished.connect(_finish)
        self._anim_group = grp
        grp.start()

    def _target_height(self) -> int:
        if self.stack.currentIndex() == 0:
            # Fixed height for exactly 5 cards (336px list area + header/pivot/footer)
            return 486
        if self.stack.currentIndex() == 1:
            return 485 if self.ed_icon_choices_wrap.isVisible() else 440
        return 585

    def _adjust_window_height(self) -> None:
        self.setFixedHeight(self._target_height())

    def hideEvent(self, event) -> None:
        self.tick_timer.stop()
        if hasattr(self, "hotkey_recorder") and self.hotkey_recorder.is_recording():
            self.hotkey_recorder.cancel_recording()
        if not self._suspend_purge:
            self._purge_secrets_from_memory()
        super().hideEvent(event)

    def changeEvent(self, event) -> None:
        if event.type() == event.Type.ActivationChange and not self.isActiveWindow():
            if self.stack.currentIndex() == 0 and not self.manage_mode and self.isVisible() and not self._is_hiding:
                self.hide_animated()
        super().changeEvent(event)

    # ---------------- PIVOT & LIST ----------------
    def _rebuild_pivot(self) -> None:
        self.pivot.clear()
        groups: list[str] = []
        if any(a.get("pinned") for a in self.accounts):
            groups.append("Обране")
        seen = set(groups)
        for a in self.accounts:
            g = a.get("group") or "Загальне"
            if g not in seen:
                seen.add(g)
                groups.append(g)

        if not groups:
            self.groups_list = []
            self.active_group = ""
            self.pivot_scroll.setVisible(False)
            return

        # Dynamic group promotion for Smart Context match
        if not self.manage_mode and self._matched_account_id:
            matched_acc = next((a for a in self.accounts if a.get("id") == self._matched_account_id), None)
            if matched_acc:
                target_grp = str(matched_acc.get("group") or "Загальне")
                if target_grp in groups:
                    groups.remove(target_grp)
                    groups.insert(0, target_grp)
                    self.active_group = target_grp

        self.groups_list = groups
        self.pivot_scroll.setVisible(True)
        if self.active_group not in groups:
            self.active_group = groups[0]

        for g in groups:
            self.pivot.addItem(
                routeKey=g,
                text=g,
                onClick=lambda checked=False, grp=g: self._select_group(grp),
            )
        self.pivot.setCurrentItem(self.active_group)

    def _select_group(self, group: str) -> None:
        self.active_group = group
        self.selected_idx = 0
        self._rebuild_list()
        self._adjust_window_height()
        if not self.manage_mode:
            self.search_in.setFocus()

    def _on_search_changed(self) -> None:
        self.selected_idx = 0
        self._rebuild_list()
        self._adjust_window_height()

    def _rebuild_list(self) -> None:
        while self.list_layout.count():
            item = self.list_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self.cards.clear()

        query = "" if self.manage_mode else self.search_in.text().strip().lower()
        filtered = []
        for a in self.accounts:
            if query:
                hay = f"{a.get('name', '')} {a.get('desc', '')} {a.get('group', '')}".lower()
                if query not in hay:
                    continue
            else:
                if self.active_group == "Обране":
                    if not a.get("pinned"):
                        continue
                elif self.active_group and (a.get("group") or "Загальне") != self.active_group:
                    continue
            filtered.append(a)

        if not self.manage_mode:
            pinned = [a for a in filtered if a.get("pinned")]
            normal = [a for a in filtered if not a.get("pinned")]
            filtered = pinned + normal
            if self._matched_account_id:
                for idx, a in enumerate(filtered):
                    if a.get("id") == self._matched_account_id:
                        if idx > 0:
                            filtered.insert(0, filtered.pop(idx))
                        break

        self.filtered_accounts = filtered

        if not filtered:
            msg = (
                "Нічого не знайдено"
                if self.accounts
                else "Немає 2FA ключів. Натисни іконку олівця щоб додати."
            )
            empty = CaptionLabel(msg)
            empty.setAlignment(Qt.AlignCenter)
            empty.setContentsMargins(0, 36, 0, 36)
            self.list_layout.addWidget(empty)
            return

        if self.selected_idx >= len(filtered):
            self.selected_idx = max(0, len(filtered) - 1)

        rem = remaining_ms()
        for idx, acc in enumerate(filtered):
            card = AccountCard(acc, manage_mode=self.manage_mode)
            card.set_selected(idx == self.selected_idx and not self.manage_mode)
            card.update_code(rem)
            card.clicked_account.connect(self._copy_account)
            card.qr_requested.connect(self._show_account_qr)
            card.edit_requested.connect(self.open_editor)
            card.pin_toggled.connect(self._toggle_pin)
            card.delete_requested.connect(self._delete_account)
            card.drag_started.connect(self._on_card_drag_started)
            card.drag_moved.connect(self._on_card_drag_moved)
            card.drag_finished.connect(self._on_card_drag_finished)
            self.cards.append(card)
            self.list_layout.addWidget(card)
        self.list_layout.addStretch()

    def _tick(self) -> None:
        rem = remaining_ms()
        self.ring_timer.set_remaining_ms(rem)
        if not self.manage_mode:
            for card in self.cards:
                card.update_code(rem)

    def _copy_account(self, account: dict, auto_paste: bool = False) -> None:
        code = generate_totp_for_account(account)
        if code == "ERR":
            self._notify("Помилка генерації коду", error=True)
            return

        if learn_context_association(self.settings, self._current_ctx, str(account.get("id") or "")):
            save_settings(self.settings)

        if not auto_paste:
            if not set_clipboard_secret(code):
                QApplication.clipboard().setText(code)
            self._last_copied_code = code
            if self.settings.get("auto_clear_clipboard", True):
                sec = int(self.settings.get("clear_clipboard_seconds", 30))
                self.clip_clear_timer.start(sec * 1000)

        for card in self.cards:
            if card.account.get("id") == account.get("id"):
                card.show_copied_state()
                break

        def finish():
            if auto_paste:
                self.hide_animated(
                    on_done=lambda c=code: QTimer.singleShot(70, lambda: send_unicode_text(c, press_enter=True))
                )
            else:
                self.hide_animated()

        QTimer.singleShot(110, finish)

    def _clear_clipboard_if_unchanged(self) -> None:
        cb = QApplication.clipboard()
        if cb.text() == self._last_copied_code:
            cb.clear()

    def _show_account_qr(self, account: dict) -> None:
        try:
            uri = build_otpauth_uri(account)
            png_bytes = generate_qr_png_bytes(uri, size=220)
            dlg = QRDialog(account, png_bytes, self)
            dlg.exec()
        except Exception as e:
            self._notify(f"Не вдалося згенерувати QR: {e}", error=True)

    def _toggle_pin(self, account: dict) -> None:
        for a in self.accounts:
            if a.get("id") == account.get("id"):
                a["pinned"] = not a.get("pinned", False)
                break
        self._save_accounts_safe()
        self._rebuild_pivot()
        self._rebuild_list()

    def _delete_account(self, account: dict) -> None:
        box = MessageBox(
            "Видалити ключ?",
            f"Видалити «{account.get('name', '2FA')}» назавжди?",
            self,
        )
        box.yesButton.setText("Видалити")
        box.cancelButton.setText("Скасувати")
        if not box.exec():
            return
        self.accounts = [a for a in self.accounts if a.get("id") != account.get("id")]
        if not self._save_accounts_safe():
            return
        self._rebuild_pivot()
        self._rebuild_list()
        self._adjust_window_height()
        self._notify("Ключ видалено")

    def _merge_imported_accounts(self, items: list[dict]) -> tuple[int, int]:
        """Deduplicate by normalized secret; update missing desc/icon on existing entries."""
        by_secret = {normalize_secret(a.get("secret", "")): a for a in self.accounts if a.get("secret")}
        added, updated = 0, 0
        for it in items:
            sec = normalize_secret(it.get("secret", ""))
            if not sec:
                continue
            existing = by_secret.get(sec)
            if existing:
                changed = False
                if not existing.get("desc") and it.get("desc"):
                    existing["desc"] = it["desc"]
                    changed = True
                if not existing.get("icon") and it.get("icon"):
                    existing["icon"] = it["icon"]
                    changed = True
                if changed:
                    updated += 1
            else:
                new_acc = {
                    "id": str(uuid.uuid4()),
                    "name": it.get("name") or "2FA",
                    "desc": it.get("desc") or "",
                    "secret": sec,
                    "group": it.get("group") or "Загальне",
                    "icon": it.get("icon") or "",
                    "pinned": bool(it.get("pinned", False)),
                    "digits": it.get("digits", 6),
                    "period": it.get("period", 30),
                    "algorithm": it.get("algorithm", "SHA1"),
                }
                self.accounts.append(new_acc)
                by_secret[sec] = new_acc
                added += 1
        if added or updated:
            if self._save_accounts_safe():
                self._load_accounts_safe()
        return added, updated

    def _on_card_drag_started(self, card: AccountCard, global_y: int) -> None:
        if card not in self.cards or len(self.cards) < 2:
            return
        idx = self.cards.index(card)
        self._drag_card = card
        self._drag_slot_idx = idx
        local_pos = self.list_content.mapFromGlobal(card.mapToGlobal(card.rect().topLeft()))
        self._drag_offset_y = global_y - int(card.mapToGlobal(card.rect().topLeft()).y())

        # Create magnetic drop slot placeholder
        ph = QWidget(self.list_content)
        ph.setFixedHeight(card.height())
        accent = themeColor().name()
        ph.setStyleSheet(
            f"background: rgba(255, 255, 255, 8); border: 1.5px dashed {accent}; border-radius: 8px;"
        )
        self._drag_placeholder = ph

        # Replace card in layout with placeholder; float card above siblings
        self.list_layout.removeWidget(card)
        self.list_layout.insertWidget(idx, ph)
        card.setParent(self.list_content)
        card.setGeometry(local_pos.x(), local_pos.y(), card.width(), card.height())
        card.set_dragging_visual(True)
        card.show()
        card.raise_()

    def _on_card_drag_moved(self, card: AccountCard, global_y: int) -> None:
        if self._drag_card is not card or self._drag_placeholder is None:
            return
        # Clamp strictly within the cards list bounds even if cursor leaves window
        content_top_global = int(self.list_content.mapToGlobal(self.list_content.rect().topLeft()).y())
        raw_y = global_y - content_top_global - self._drag_offset_y
        max_y = max(0, self.list_content.height() - card.height() - 4)
        clamped_y = max(0, min(max_y, raw_y))
        card.move(card.x(), clamped_y)

        # Compute magnetic target slot from card center
        step = card.height() + self.list_layout.spacing()
        center_y = clamped_y + card.height() // 2
        target_idx = max(0, min(len(self.cards) - 1, center_y // max(1, step)))

        if target_idx != self._drag_slot_idx:
            self._drag_slot_idx = target_idx
            self.list_layout.removeWidget(self._drag_placeholder)
            self.list_layout.insertWidget(target_idx, self._drag_placeholder)
            card.raise_()

    def _on_card_drag_finished(self, card: AccountCard) -> None:
        if self._drag_card is not card or self._drag_placeholder is None:
            return
        old_idx = self.cards.index(card)
        new_idx = self._drag_slot_idx

        # Snap card into magnetic slot
        self.list_layout.removeWidget(self._drag_placeholder)
        self._drag_placeholder.deleteLater()
        self._drag_placeholder = None
        self.list_layout.insertWidget(new_idx, card)
        card.set_dragging_visual(False)
        self._drag_card = None
        self._drag_slot_idx = -1

        if old_idx != new_idx:
            # Reorder in self.cards and persist to self.accounts
            moved_card = self.cards.pop(old_idx)
            self.cards.insert(new_idx, moved_card)

            visible_ids = [c.account.get("id") for c in self.cards]
            visible_set = set(visible_ids)
            id_to_acc = {a.get("id"): a for a in self.accounts}
            reordered_visible = [id_to_acc[i] for i in visible_ids if i in id_to_acc]

            it = iter(reordered_visible)
            self.accounts = [next(it) if a.get("id") in visible_set else a for a in self.accounts]
            if self._save_accounts_safe():
                self._notify("Порядок збережено")

    # ---------------- KEYBOARD NAVIGATION ----------------
    def eventFilter(self, obj, event) -> bool:
        if obj is self.search_in and event.type() == QEvent.KeyPress:
            if event.key() in (Qt.Key_Left, Qt.Key_Right):
                if self.search_in.text():
                    self.search_in.clear()
                self._switch_group_by_step(-1 if event.key() == Qt.Key_Left else 1)
                return True
        return super().eventFilter(obj, event)

    def _switch_group_by_step(self, step: int) -> None:
        if self.stack.currentIndex() != 0 or self.manage_mode or len(self.groups_list) <= 1:
            return
        cur_idx = self.groups_list.index(self.active_group) if self.active_group in self.groups_list else 0
        new_grp = self.groups_list[(cur_idx + step) % len(self.groups_list)]
        self.pivot.setCurrentItem(new_grp)
        self._select_group(new_grp)
        item_w = self.pivot.widget(new_grp)
        if item_w is not None:
            self.pivot_scroll.ensureWidgetVisible(item_w)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        key = event.key()
        mods = event.modifiers()

        if key == Qt.Key_Escape:
            if self.stack.currentIndex() != 0:
                if self._opened_standalone or self.stack.currentIndex() == 2:
                    self.hide()
                else:
                    self.show_list_page()
            elif self.manage_mode:
                self.set_manage_mode(False)
            elif self.search_in.text():
                self.search_in.clear()
            else:
                self.hide_animated()
            return

        if (mods & Qt.ControlModifier) and key == Qt.Key_N:
            self.set_manage_mode(True)
            self.open_editor(None)
            return

        if self.stack.currentIndex() == 0 and not self.manage_mode:
            if key in (Qt.Key_Left, Qt.Key_Right):
                if self.search_in.text():
                    self.search_in.clear()
                self._switch_group_by_step(-1 if key == Qt.Key_Left else 1)
                return
            if self.cards:
                if key == Qt.Key_Down:
                    self.selected_idx = (self.selected_idx + 1) % len(self.cards)
                    self._sync_selection()
                    return
                if key == Qt.Key_Up:
                    self.selected_idx = (self.selected_idx - 1) % len(self.cards)
                    self._sync_selection()
                    return
                if key in (Qt.Key_Return, Qt.Key_Enter):
                    # Enter -> direct auto-type + Enter (bypassing clipboard); Shift+Enter -> copy to clipboard
                    auto_paste = not bool(mods & Qt.ShiftModifier)
                    self._copy_account(self.filtered_accounts[self.selected_idx], auto_paste)
                    return

        super().keyPressEvent(event)

    def _sync_selection(self) -> None:
        for i, card in enumerate(self.cards):
            card.set_selected(i == self.selected_idx)
        if 0 <= self.selected_idx < len(self.cards):
            self.list_scroll.ensureWidgetVisible(self.cards[self.selected_idx])

    # ---------------- DRAG & DROP FILES ----------------
    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def _import_file_interactive(self, path: str) -> tuple[list[dict], str]:
        try:
            return import_from_file(path)
        except ImportPasswordRequiredError as err:
            dlg = PasswordPrompt("Пароль від файлу", str(err), self)
            if not dlg.exec():
                return [], ""
            pwd = dlg.password()
            if not pwd:
                return [], ""
            return import_from_file(path, password=pwd)

    def dropEvent(self, event) -> None:
        if not event.mimeData().hasUrls():
            return
        collected: list[dict] = []
        sources: list[str] = []
        last_err: str = ""
        for url in event.mimeData().urls():
            path = url.toLocalFile()
            if not path or not os.path.isfile(path):
                continue
            try:
                items, src = self._import_file_interactive(path)
                if items:
                    collected.extend(items)
                    if src and src not in sources:
                        sources.append(src)
            except Exception as e:
                last_err = str(e)
        if collected:
            added, updated = self._merge_imported_accounts(collected)
            self._rebuild_pivot()
            self._rebuild_list()
            self._adjust_window_height()
            src_label = f" ({', '.join(sources)})" if sources else ""
            self._notify(f"Додано: {added}, оновлено: {updated}{src_label}")
        elif last_err:
            self._notify(last_err, error=True)
        else:
            self._notify("Не знайдено 2FA ключів у файлі", error=True)

    # ---------------- EDITOR PAGE ----------------
    def show_list_page(self) -> None:
        self.stack.setCurrentIndex(0)
        self._load_accounts_safe()
        self._rebuild_pivot()
        self._rebuild_list()
        self._adjust_window_height()
        self._reset_footer_hint()
        if not self.manage_mode:
            self.search_in.setFocus()

    def open_editor(self, account: dict | None, standalone: bool = False) -> None:
        self._opened_standalone = standalone
        self.ed_back_btn.setVisible(not standalone)
        self.ed_close_btn.setVisible(standalone)
        # Populate existing groups in combo box
        self.ed_group.clear()
        existing_groups = []
        for a in self.accounts:
            g = a.get("group") or "Загальне"
            if g not in existing_groups:
                existing_groups.append(g)
        if "Загальне" not in existing_groups:
            existing_groups.insert(0, "Загальне")
        self.ed_group.addItems(existing_groups)

        if account:
            self.editing_id = account.get("id")
            self.ed_title.setText("Редагувати ключ")
            self.ed_name.setText(account.get("name", ""))
            self.ed_desc.setText(account.get("desc", ""))
            self.ed_secret.setText(account.get("secret", ""))
            self.ed_group.setText(account.get("group", "Загальне"))
            self._ed_icon_value = account.get("icon", "")
            self._ed_icon_manual = bool(self._ed_icon_value and os.path.isfile(self._ed_icon_value))
            self._ed_digits = int(account.get("digits", 6))
            self._ed_period = int(account.get("period", 30))
            self._ed_algorithm = str(account.get("algorithm", "SHA1"))
            self.ed_pinned.setChecked(bool(account.get("pinned", False)))
            self.ed_delete_btn.setVisible(True)
        else:
            self.editing_id = None
            self.ed_title.setText("Новий 2FA ключ")
            self.ed_name.clear()
            self.ed_desc.clear()
            self.ed_secret.clear()
            self.ed_group.setText(self.active_group if self.active_group and self.active_group != "Обране" else "Загальне")
            self._ed_icon_value = ""
            self._ed_icon_manual = False
            self._ed_digits = 6
            self._ed_period = 30
            self._ed_algorithm = "SHA1"
            self.ed_pinned.setChecked(False)
            self.ed_delete_btn.setVisible(False)
        self._refresh_icon_preview()
        self._on_ed_secret_changed()
        self.ed_icon_choices_wrap.setVisible(False)
        self.stack.setCurrentIndex(1)
        self._adjust_window_height()
        self.ed_name.setFocus()

    def _refresh_icon_preview(self) -> None:
        ico = self._ed_icon_value.strip()
        if ico and os.path.isfile(ico):
            pm = QPixmap(ico).scaled(34, 34, Qt.KeepAspectRatio, Qt.SmoothTransformation)
            self.ed_icon_preview.setPixmap(pm)
            self.ed_icon_preview.setText("")
        else:
            self.ed_icon_preview.setPixmap(QPixmap())
            name = self.ed_name.text().strip() or "2F"
            clean = name.replace("https://", "").replace("http://", "").strip()
            parts = [w for w in clean.replace("-", " ").replace(".", " ").split() if w]
            initials = "".join(w[0] for w in parts[:2]).upper() if parts else "2F"
            self.ed_icon_preview.setText(initials)

    def _on_ed_name_changed(self) -> None:
        if not self._ed_icon_manual:
            cached = get_cached_icon(self.ed_name.text())
            if cached:
                self._ed_icon_value = cached
            else:
                self._ed_icon_value = ""
                if self.settings.get("allow_auto_online_icons", False) and len(self.ed_name.text().strip()) >= 3:
                    self.icon_debounce.start(600)
        self._refresh_icon_preview()

    def _auto_fetch_icon(self) -> None:
        if self._ed_icon_manual or self.stack.currentIndex() != 1:
            return
        if not self.settings.get("allow_auto_online_icons", False):
            return
        q = self.ed_name.text().strip()
        if len(q) < 3:
            return
        self._start_icon_fetch(q, notify_result=False)

    def _manual_fetch_icon(self) -> None:
        q = self.ed_name.text().strip()
        if not q:
            self._notify("Спочатку введи назву сервісу або сайт", error=True)
            return
        self.ed_fetch_btn.setEnabled(False)
        self.ed_fetch_btn.setText("Пошук...")
        worker = IconSearchWorker(q, self)
        worker.finished_results.connect(self._on_icon_search_results)
        self._track_worker(worker)
        worker.start()

    def _on_icon_search_results(self, query: str, items: list) -> None:
        self.ed_fetch_btn.setEnabled(True)
        self.ed_fetch_btn.setText("Знайти іконку")

        while self.ed_icon_choices_layout.count():
            it = self.ed_icon_choices_layout.takeAt(0)
            if it.widget():
                it.widget().deleteLater()

        if not items:
            self.ed_icon_choices_wrap.setVisible(False)
            self._notify("Іконки не знайдено", error=True)
            return

        lbl = CaptionLabel("Обери:")
        self.ed_icon_choices_layout.addWidget(lbl)
        for name, path in items:
            btn = QPushButton()
            btn.setFixedSize(36, 36)
            btn.setIcon(QIcon(path))
            btn.setIconSize(btn.size() * 0.72)
            btn.setToolTip(name)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setStyleSheet(
                "QPushButton { background: rgba(255,255,255,10); border: 1px solid rgba(255,255,255,20); border-radius: 8px; }"
                "QPushButton:hover { background: rgba(255,255,255,24); border-color: rgba(255,255,255,60); }"
            )
            btn.clicked.connect(lambda checked=False, p=path: self._choose_icon_candidate(p))
            self.ed_icon_choices_layout.addWidget(btn)
        self.ed_icon_choices_layout.addStretch()
        self.ed_icon_choices_wrap.setVisible(True)
        self._adjust_window_height()

    def _choose_icon_candidate(self, path: str) -> None:
        self._ed_icon_value = path
        self._ed_icon_manual = True
        self._refresh_icon_preview()
        self.ed_icon_choices_wrap.setVisible(False)
        self._adjust_window_height()

    def _start_icon_fetch(self, query: str, notify_result: bool) -> None:
        self.ed_fetch_btn.setEnabled(False)
        worker = IconFetchWorker(query, self)
        worker.finished_icon.connect(lambda q, path: self._on_icon_fetched(q, path, notify_result))
        self._track_worker(worker)
        worker.start()

    def _on_icon_fetched(self, query: str, path: str, notify_result: bool) -> None:
        self.ed_fetch_btn.setEnabled(True)
        if path and os.path.isfile(path) and query == self.ed_name.text().strip():
            self._ed_icon_value = path
            self._refresh_icon_preview()
            if notify_result:
                self._notify("Іконку завантажено та збережено в кеш")
        elif notify_result:
            self._notify("Іконку не знайдено в інтернеті", error=True)

    def _pick_icon(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Обрати іконку", "", "Images (*.png *.ico *.jpg *.jpeg)")
        if path:
            self._ed_icon_value = path
            self._ed_icon_manual = True
            self._refresh_icon_preview()

    def _clear_icon(self) -> None:
        self._ed_icon_value = ""
        self._ed_icon_manual = True
        self._refresh_icon_preview()

    def _on_ed_secret_changed(self) -> None:
        raw = self.ed_secret.text().strip()
        if not raw:
            self.ed_secret_preview.setVisible(False)
            return
        if is_valid_secret(raw):
            code = format_code(generate_totp(raw))
            self.ed_secret_preview.setText(f"✓ Ключ коректний  •  Поточний код: {code}")
            self.ed_secret_preview.setStyleSheet("color: #4ade80; font-size: 11px;")
            self.ed_secret_preview.setVisible(True)
        elif raw.lower().startswith(("otpauth://", "otpauth-migration://")):
            self.ed_secret_preview.setText("✓ Розпізнано URI (буде імпортовано при збереженні)")
            self.ed_secret_preview.setStyleSheet("color: #4ade80; font-size: 11px;")
            self.ed_secret_preview.setVisible(True)
        else:
            self.ed_secret_preview.setText("Некоректний Base32 ключ")
            self.ed_secret_preview.setStyleSheet("color: #fb7185; font-size: 11px;")
            self.ed_secret_preview.setVisible(True)

    def _save_editor(self) -> None:
        raw_secret = self.ed_secret.text().strip()
        if raw_secret.lower().startswith(("otpauth://", "otpauth-migration://")):
            items = parse_qr_payload(raw_secret)
            if not items:
                self._notify("Некоректний otpauth URI", error=True)
                return
            if len(items) > 1:
                added, updated = self._merge_imported_accounts(items)
                self.show_list_page()
                self._notify(f"Додано: {added}, оновлено: {updated}")
                return
            raw_secret = items[0]["secret"]
            self._ed_digits = int(items[0].get("digits", 6))
            self._ed_period = int(items[0].get("period", 30))
            self._ed_algorithm = str(items[0].get("algorithm", "SHA1"))
            if not self.ed_name.text().strip() and items[0].get("name"):
                self.ed_name.setText(items[0]["name"])
            if not self.ed_desc.text().strip() and items[0].get("desc"):
                self.ed_desc.setText(items[0]["desc"])

        name = self.ed_name.text().strip()
        desc = self.ed_desc.text().strip()
        secret = normalize_secret(raw_secret)
        group = self.ed_group.text().strip() or "Загальне"
        icon = self._ed_icon_value.strip()
        pinned = self.ed_pinned.isChecked()

        if not name:
            self._notify("Введи назву сервісу", error=True)
            return
        if not is_valid_secret(secret):
            self._notify("Некоректний Base32 ключ", error=True)
            return

        payload = {
            "name": name,
            "desc": desc,
            "secret": secret,
            "group": group,
            "icon": icon,
            "pinned": pinned,
            "digits": self._ed_digits,
            "period": self._ed_period,
            "algorithm": self._ed_algorithm,
        }

        if self.editing_id:
            for a in self.accounts:
                if a.get("id") == self.editing_id:
                    a.update(payload)
                    break
        else:
            payload["id"] = str(uuid.uuid4())
            self.accounts.append(payload)
        if not self._save_accounts_safe():
            return
        if self._opened_standalone:
            self.hide()
        else:
            self.show_list_page()
            self._notify("Збережено")

    def _delete_current(self) -> None:
        if not self.editing_id:
            return
        box = MessageBox(
            "Видалити ключ?",
            f"Видалити «{self.ed_name.text().strip() or '2FA'}» назавжди?",
            self,
        )
        box.yesButton.setText("Видалити")
        box.cancelButton.setText("Скасувати")
        if not box.exec():
            return
        self.accounts = [a for a in self.accounts if a.get("id") != self.editing_id]
        if not self._save_accounts_safe():
            return
        self.show_list_page()
        self._notify("Ключ видалено")

    def _handle_imported_items(self, items: list[dict]) -> None:
        if not items:
            self._notify("Не знайдено 2FA ключів", error=True)
            return
        if len(items) == 1:
            it = items[0]
            if it.get("name"):
                self.ed_name.setText(it["name"])
            if it.get("desc"):
                self.ed_desc.setText(it["desc"])
            self.ed_secret.setText(it["secret"])
            if it.get("group"):
                self.ed_group.setText(it["group"])
            self._ed_digits = int(it.get("digits", 6))
            self._ed_period = int(it.get("period", 30))
            self._ed_algorithm = str(it.get("algorithm", "SHA1"))
            self._notify("Дані зчитано! Натисни «Зберегти»")
            return
        added, updated = self._merge_imported_accounts(items)
        self.show_list_page()
        self._notify(f"Додано: {added}, оновлено: {updated}")

    def quick_scan_qr_from_tray(self) -> None:
        """Scan QR code directly from screen via tray menu action."""
        items, err = decode_qr_from_screen()
        self.show_palette(manage=True)
        if err:
            self._notify(err, error=True)
            return
        if len(items) == 1:
            self.open_editor(None, standalone=True)
            self._handle_imported_items(items)
        else:
            added, updated = self._merge_imported_accounts(items)
            self._rebuild_pivot()
            self._rebuild_list()
            self._notify(f"QR з екрану: додано {added}, оновлено {updated}")

    def _scan_screen(self) -> None:
        self._suspend_purge = True
        self.hide()
        def _capture():
            items, err = decode_qr_from_screen()
            self.show()
            self._suspend_purge = False
            self.raise_()
            self.activateWindow()
            if err:
                self._notify(err, error=True)
                return
            self._handle_imported_items(items)
        QTimer.singleShot(180, _capture)

    def _scan_clipboard(self) -> None:
        items, err = decode_qr_from_clipboard()
        if err:
            self._notify(err, error=True)
            return
        self._handle_imported_items(items)

    def _import_2fas(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Імпорт 2FA ключів",
            "",
            "Всі підтримувані (*.sk2fa *.t2fa *.2fas *.json *.csv *.txt *.png *.jpg *.jpeg *.webp *.bmp);;Всі файли (*.*)",
        )
        if not path:
            return
        try:
            items, _ = self._import_file_interactive(path)
        except Exception as e:
            self._notify(f"Помилка: {e}", error=True)
            return
        if not items:
            self._notify("Не знайдено 2FA ключів у файлі", error=True)
            return
        self._handle_imported_items(items)

    # ---------------- SETTINGS PAGE ----------------
    def open_settings(self) -> None:
        self._opened_standalone = True
        self.settings = load_settings()
        self.sw_autostart.blockSignals(True)
        self.sw_autostart.setChecked(is_autostart_enabled())
        self.sw_autostart.blockSignals(False)

        self.sw_autoclear.blockSignals(True)
        self.sw_autoclear.setChecked(bool(self.settings.get("auto_clear_clipboard", True)))
        self.sw_autoclear.blockSignals(False)

        self.sw_ntp.blockSignals(True)
        self.sw_ntp.setChecked(bool(self.settings.get("use_ntp_time", False)))
        self.sw_ntp.blockSignals(False)

        self.hotkey_recorder.set_hotkey(str(self.settings.get("hotkey") or DEFAULT_HOTKEY))

        self.ed_update_url.setText(str(self.settings.get("update_url") or DEFAULT_UPDATE_URL))

        self.stack.setCurrentIndex(2)
        self._adjust_window_height()

    def _launch_uninstaller(self) -> None:
        installer_py = os.path.join(os.path.dirname(os.path.abspath(self.script_path)), "installer_gui.py")
        if not os.path.isfile(installer_py):
            self._notify("Не знайдено installer_gui.py", error=True)
            return
        pythonw = sys.executable
        if pythonw.lower().endswith("python.exe") and os.path.isfile(pythonw[:-10] + "pythonw.exe"):
            pythonw = pythonw[:-10] + "pythonw.exe"
        subprocess.Popen([pythonw, installer_py, "--uninstall"], close_fds=True)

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
        worker = UpdateCheckWorker(url, self)
        worker.update_available.connect(self._on_update_available)
        worker.up_to_date.connect(self._on_up_to_date)
        worker.failed.connect(self._on_update_failed)
        self._track_worker(worker)
        worker.start()

    def prompt_update_from_background(self, info: dict) -> None:
        """Show native update prompt automatically when a new version is found on startup."""
        remote_ver = info.get("version", "?")
        if info.get("requires_full_setup"):
            box = MessageBox(
                f"Доступне оновлення v{remote_ver}",
                "Ця версія потребує повний інсталятор (ShieldKey_Quick_Setup.zip).",
                None,
            )
            box.yesButton.setText("Зрозуміло")
            box.cancelButton.hide()
            box.exec()
            return

        box = MessageBox(
            f"Доступне оновлення v{remote_ver}",
            f"Знайдено нову версію ShieldKey_Quick (поточна: v{APP_VERSION}).\n"
            "Завантажити та встановити оновлення зараз?",
            None,
        )
        box.yesButton.setText("Оновити")
        box.cancelButton.setText("Пізніше")
        if not box.exec():
            return

        dl = UpdateDownloadWorker(info, self)
        dl.staged_ready.connect(self._on_update_staged)
        dl.failed.connect(self._on_update_failed)
        self._track_worker(dl)
        dl.start()

    def _on_update_available(self, info: dict) -> None:
        self.upd_btn.setEnabled(True)
        self.upd_btn.setText("Перевірити")
        remote_ver = info.get("version", "?")
        if info.get("requires_full_setup"):
            self._notify(
                f"v{remote_ver} потребує повний інсталятор ShieldKey_Quick_Setup.zip",
                error=True,
            )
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
        self._notify(f"Помилка перевірки: {err}", error=True)

    def _on_autostart_toggled(self, checked: bool) -> None:
        set_autostart(checked, self.script_path)
        self.settings["autostart"] = checked
        save_settings(self.settings)

    def _on_autoclear_toggled(self, checked: bool) -> None:
        self.settings["auto_clear_clipboard"] = checked
        save_settings(self.settings)

    def _on_ntp_toggled(self, checked: bool) -> None:
        self.settings["use_ntp_time"] = checked
        save_settings(self.settings)
        if not checked:
            set_time_offset(0.0)
            self._notify("Використовується системний час ПК")
            return
        w = NtpCheckWorker(self)
        w.checked.connect(self._on_ntp_manual_synced)
        w.failed.connect(lambda err: self._notify(f"NTP недоступний: {err}", error=True))
        self._track_worker(w)
        w.start()

    def _on_ntp_manual_synced(self, offset: float) -> None:
        set_time_offset(offset)
        self._notify(f"Час NTP синхронізовано (поправка: {offset:+.1f} с)")

    def handle_startup_ntp_check(self, offset: float) -> None:
        """Apply NTP offset if enabled, or prompt user if PC clock drifted > 5s."""
        self.settings = load_settings()
        if self.settings.get("use_ntp_time", False):
            set_time_offset(offset)
            return
        if abs(offset) <= DRIFT_WARN_SECONDS:
            return
        direction = "відстає" if offset > 0 else "поспішає"
        box = MessageBox(
            "Розсинхронізація годинника ПК",
            f"Системний годинник {direction} на {abs(offset):.1f} сек.\n"
            "Через це 2FA-коди можуть не підходити.\n\n"
            "Перейти на точний час з інтернету (NTP)?",
            None,
        )
        box.yesButton.setText("Використовувати NTP")
        box.cancelButton.setText("Залишити час ПК")
        if box.exec():
            self.settings["use_ntp_time"] = True
            save_settings(self.settings)
            set_time_offset(offset)

    def _import_qr_screen_from_settings(self) -> None:
        self._suspend_purge = True
        self.hide()
        def _capture():
            items, err = decode_qr_from_screen()
            self.show()
            self._suspend_purge = False
            self.raise_()
            self.activateWindow()
            if err:
                self._notify(err, error=True)
                return
            added, updated = self._merge_imported_accounts(items)
            self._notify(f"Додано: {added}, оновлено: {updated}")
        QTimer.singleShot(180, _capture)

    def _import_qr_clip_from_settings(self) -> None:
        items, err = decode_qr_from_clipboard()
        if err:
            self._notify(err, error=True)
            return
        added, updated = self._merge_imported_accounts(items)
        self._notify(f"Додано: {added}, оновлено: {updated}")

    def _selective_export(self) -> None:
        if not self.accounts:
            self._notify("Немає акаунтів для експорту", error=True)
            return
        dlg = SelectiveExportDialog(self.accounts, self)
        if not dlg.exec():
            return
        chosen = dlg.selected_accounts()
        if not chosen:
            self._notify("Не обрано жодного ключа", error=True)
            return
        fmt = dlg.selected_format()
        if fmt == "sk2fa":
            pwd_dlg = PasswordPrompt("Пароль для бекапу", "Введи пароль шифрування", self)
            if not pwd_dlg.exec() or not pwd_dlg.password():
                return
            path, _ = QFileDialog.getSaveFileName(
                self, "Зберегти вибірковий бекап", "shieldkey_selected.sk2fa", "ShieldKey Backup (*.sk2fa)"
            )
            if not path:
                return
            try:
                export_encrypted_backup(path, chosen, pwd_dlg.password())
                self._notify(f"Експортовано: {len(chosen)} (.sk2fa)")
            except Exception as e:
                self._notify(str(e), error=True)
        elif fmt == "2fas":
            path, _ = QFileDialog.getSaveFileName(
                self, "Зберегти у форматі 2FAS", "shieldkey_selected.2fas", "2FAS Backup (*.2fas)"
            )
            if not path:
                return
            try:
                export_2fas_file(path, chosen)
                self._notify(f"Експортовано: {len(chosen)} (.2fas)")
            except Exception as e:
                self._notify(str(e), error=True)
        else:
            path, _ = QFileDialog.getSaveFileName(
                self, "Зберегти список otpauth://", "shieldkey_selected.txt", "Text URI List (*.txt)"
            )
            if not path:
                return
            try:
                export_otpauth_txt(path, chosen)
                self._notify(f"Експортовано: {len(chosen)} (.txt)")
            except Exception as e:
                self._notify(str(e), error=True)

    def _export_backup(self) -> None:
        if not self.accounts:
            self._notify("Немає акаунтів для експорту", error=True)
            return
        dlg = PasswordPrompt("Пароль для бекапу", "Введи пароль шифрування", self)
        if not dlg.exec():
            return
        pwd = dlg.password()
        if not pwd:
            self._notify("Пароль не може бути порожнім", error=True)
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Зберегти бекап", "shieldkey_backup.sk2fa", "ShieldKey Backup (*.sk2fa);;Legacy Backup (*.t2fa)"
        )
        if not path:
            return
        try:
            export_encrypted_backup(path, self.accounts, pwd)
            self._notify(f"Експортовано: {len(self.accounts)}")
        except Exception as e:
            self._notify(str(e), error=True)

    def _import_backup(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Імпорт 2FA ключів",
            "",
            "Всі підтримувані (*.sk2fa *.t2fa *.2fas *.json *.csv *.txt *.png *.jpg *.jpeg *.webp *.bmp);;Всі файли (*.*)",
        )
        if not path:
            return
        try:
            items, source = self._import_file_interactive(path)
            if not items:
                if source:
                    self._notify("У файлі не знайдено 2FA ключів", error=True)
                return
            added, updated = self._merge_imported_accounts(items)
            self._notify(f"{source}: додано {added}, оновлено {updated}")
        except Exception as e:
            self._notify(str(e), error=True)

    # ---------------- NOTIFICATIONS & DRAGGING ----------------
    def _notify(self, text: str, error: bool = False) -> None:
        fn = InfoBar.error if error else InfoBar.success
        fn(
            title="",
            content=text,
            isClosable=False,
            position=InfoBarPosition.TOP,
            duration=2200,
            parent=self,
        )

    def _reset_footer_hint(self) -> None:
        if self.manage_mode:
            self.footer_lbl.setText("Перетягуй ⋮⋮ для порядку  •  Кидай QR / .2fas у вікно  •  Esc назад")
        else:
            self.footer_lbl.setText("↑↓ вибір  •  Enter автовставка  •  Shift+Enter у буфер  •  Esc закрити")

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton and event.position().y() < 56:
            self._drag_pos = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:
        if self._drag_pos is not None and event.buttons() & Qt.LeftButton:
            self.move(event.globalPosition().toPoint() - self._drag_pos)
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        self._drag_pos = None
        super().mouseReleaseEvent(event)
