"""Settings tab builders (General, Data & Backup, System) with WinUI 3 SettingRowCard."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QVBoxLayout, QWidget

from qfluentwidgets import (
    BodyLabel,
    CaptionLabel,
    CardWidget,
    FluentIcon as FIF,
    IconWidget,
    LineEdit,
    PushButton,
    SmoothScrollArea,
    StrongBodyLabel,
    SubtitleLabel,
    SwitchButton,
    TransparentToolButton,
)

from core.hotkeys import DEFAULT_HOTKEY
from core.updater import APP_VERSION, DEFAULT_UPDATE_URL, GITHUB_UPDATE_URL
from ui.dialogs import HotkeyRecorderWidget


class SettingRowCard(CardWidget):
    """Compact WinUI 3 setting card: icon + title/subtitle + right-side widget."""

    def __init__(self, icon, title: str, desc: str, parent=None) -> None:
        super().__init__(parent)
        self.setBorderRadius(8)
        row = QHBoxLayout(self)
        row.setContentsMargins(14, 10, 14, 10)
        row.setSpacing(12)

        ic = IconWidget(icon, self)
        ic.setFixedSize(18, 18)
        row.addWidget(ic)

        col = QVBoxLayout()
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(1)
        self.title_lbl = BodyLabel(title, self)
        self.desc_lbl = CaptionLabel(desc, self)
        col.addWidget(self.title_lbl)
        col.addWidget(self.desc_lbl)
        row.addLayout(col, 1)

        self.right_box = QHBoxLayout()
        self.right_box.setContentsMargins(0, 0, 0, 0)
        self.right_box.setSpacing(6)
        row.addLayout(self.right_box)


def _wrap_scroll(content: QWidget) -> SmoothScrollArea:
    area = SmoothScrollArea()
    area.setWidgetResizable(True)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
    area.setStyleSheet("background: transparent; border: none;")
    area.setWidget(content)
    return area


def build_general_tab(win) -> SmoothScrollArea:
    page = QWidget()
    page.setStyleSheet("background: transparent;")
    v = QVBoxLayout(page)
    v.setContentsMargins(18, 16, 18, 16)
    v.setSpacing(10)
    v.addWidget(SubtitleLabel("Загальне"))

    # Hotkey card
    c_hk = SettingRowCard(FIF.COMMAND_PROMPT, "Глобальний хоткей", "Клікніть по клавішах для зміни")
    win.hotkey_recorder = HotkeyRecorderWidget(DEFAULT_HOTKEY, c_hk)
    win.hotkey_recorder.recording_changed.connect(win.hotkey_recording_changed.emit)
    win.hotkey_recorder.hotkey_captured.connect(win.hotkey_change_requested.emit)
    win.hotkey_recorder.validation_error.connect(lambda msg: win._notify(msg, error=True))
    reset_btn = TransparentToolButton(FIF.SYNC, c_hk)
    reset_btn.setFixedSize(30, 30)
    reset_btn.setToolTip(f"Скинути на {DEFAULT_HOTKEY}")
    reset_btn.clicked.connect(lambda: win.hotkey_change_requested.emit(DEFAULT_HOTKEY))
    c_hk.right_box.addWidget(win.hotkey_recorder)
    c_hk.right_box.addWidget(reset_btn)
    v.addWidget(c_hk)

    # Autostart
    c_auto = SettingRowCard(FIF.POWER_BUTTON, "Запускати з Windows", "Тихий запуск у системному треї")
    win.sw_autostart = SwitchButton(c_auto)
    win.sw_autostart.checkedChanged.connect(win._on_autostart_toggled)
    c_auto.right_box.addWidget(win.sw_autostart)
    v.addWidget(c_auto)

    # Clipboard autoclear
    c_clip = SettingRowCard(FIF.PASTE, "Очищати буфер через 30 сек", "Для копіювання через Shift+Enter")
    win.sw_autoclear = SwitchButton(c_clip)
    win.sw_autoclear.checkedChanged.connect(win._on_autoclear_toggled)
    c_clip.right_box.addWidget(win.sw_autoclear)
    v.addWidget(c_clip)

    # NTP internet time
    win.card_ntp = SettingRowCard(FIF.DATE_TIME, "Точний час з інтернету (NTP)", "Системний час ПК")
    win.sw_ntp = SwitchButton(win.card_ntp)
    win.sw_ntp.checkedChanged.connect(win._on_ntp_toggled)
    win.card_ntp.right_box.addWidget(win.sw_ntp)
    v.addWidget(win.card_ntp)

    # Show/hide codes
    c_show = SettingRowCard(FIF.VIEW, "Показувати коди в списку", "Вимкніть, щоб приховати цифри від сторонніх")
    win.sw_show_codes = SwitchButton(c_show)
    win.sw_show_codes.checkedChanged.connect(win._on_show_codes_toggled)
    c_show.right_box.addWidget(win.sw_show_codes)
    v.addWidget(c_show)

    # Hotkey-only stealth mode
    c_stealth = SettingRowCard(
        FIF.HIDE, "Тільки по хоткею", "Приховує хоткей із трею; Налаштування — через ⚙ у вікні"
    )
    win.sw_hotkey_only = SwitchButton(c_stealth)
    win.sw_hotkey_only.checkedChanged.connect(win._on_hotkey_only_toggled)
    c_stealth.right_box.addWidget(win.sw_hotkey_only)
    v.addWidget(c_stealth)

    # Smart Context
    win.card_ctx = SettingRowCard(FIF.APPLICATION, "Авто-підбір (Smart Context)", "Вивчено зв'язок: 0")
    clear_ctx_btn = PushButton("Очистити", win.card_ctx)
    clear_ctx_btn.setFixedHeight(28)
    clear_ctx_btn.clicked.connect(win._clear_context_map)
    win.card_ctx.right_box.addWidget(clear_ctx_btn)
    v.addWidget(win.card_ctx)

    v.addStretch()
    return _wrap_scroll(page)


def build_data_tab(win) -> SmoothScrollArea:
    page = QWidget()
    page.setStyleSheet("background: transparent;")
    v = QVBoxLayout(page)
    v.setContentsMargins(18, 16, 18, 16)
    v.setSpacing(10)
    v.addWidget(SubtitleLabel("Дані та бекап"))

    # Import card
    imp_card = CardWidget(page)
    imp_card.setBorderRadius(8)
    iv = QVBoxLayout(imp_card)
    iv.setContentsMargins(14, 12, 14, 12)
    iv.setSpacing(8)
    iv.addWidget(StrongBodyLabel("Імпорт 2FA ключів", imp_card))
    iv.addWidget(CaptionLabel("Google Auth QR, 2FAS, Aegis, Bitwarden, KeePassXC, Ente Auth, Raivo, .sk2fa", imp_card))
    row1 = QHBoxLayout()
    row1.setSpacing(8)
    b_scr = PushButton(FIF.QRCODE, "QR з екрану", imp_card)
    b_scr.clicked.connect(win._import_qr_screen)
    b_clip = PushButton(FIF.PASTE, "QR з буфера", imp_card)
    b_clip.clicked.connect(win._import_qr_clip)
    b_file = PushButton(FIF.FOLDER, "Імпорт файлу...", imp_card)
    b_file.clicked.connect(win._import_file)
    row1.addWidget(b_scr)
    row1.addWidget(b_clip)
    row1.addWidget(b_file)
    iv.addLayout(row1)
    v.addWidget(imp_card)

    # Export card
    exp_card = CardWidget(page)
    exp_card.setBorderRadius(8)
    ev = QVBoxLayout(exp_card)
    ev.setContentsMargins(14, 12, 14, 12)
    ev.setSpacing(8)
    ev.addWidget(StrongBodyLabel("Резервне копіювання та експорт", exp_card))
    ev.addWidget(CaptionLabel("Портативний зашифрований бекап (.sk2fa) або вибірковий експорт груп", exp_card))
    row2 = QHBoxLayout()
    row2.setSpacing(8)
    b_all = PushButton(FIF.SAVE, "Експорт усіх (.sk2fa)", exp_card)
    b_all.clicked.connect(win._export_all)
    b_sel = PushButton(FIF.CHECKBOX, "Вибірковий експорт...", exp_card)
    b_sel.clicked.connect(win._selective_export)
    row2.addWidget(b_all, 1)
    row2.addWidget(b_sel, 1)
    ev.addLayout(row2)
    v.addWidget(exp_card)

    v.addStretch()
    return _wrap_scroll(page)


def build_system_tab(win) -> SmoothScrollArea:
    page = QWidget()
    page.setStyleSheet("background: transparent;")
    v = QVBoxLayout(page)
    v.setContentsMargins(18, 16, 18, 16)
    v.setSpacing(10)
    v.addWidget(SubtitleLabel("Система"))

    # Security status card
    win.card_sec = SettingRowCard(FIF.CERTIFICATE, "Статус захисту бази", "Перевірка...")
    v.addWidget(win.card_sec)

    # Updates card
    upd_card = CardWidget(page)
    upd_card.setBorderRadius(8)
    uv = QVBoxLayout(upd_card)
    uv.setContentsMargins(14, 12, 14, 12)
    uv.setSpacing(8)
    uh = QHBoxLayout()
    uh.addWidget(StrongBodyLabel(f"Оновлення (v{APP_VERSION})", upd_card))
    uh.addStretch()
    btn_gh = PushButton("GitHub", upd_card)
    btn_gh.setFixedHeight(26)
    btn_gh.clicked.connect(lambda: win._set_update_channel(GITHUB_UPDATE_URL, "GitHub"))
    uh.addWidget(btn_gh)
    uv.addLayout(uh)

    ur = QHBoxLayout()
    ur.setSpacing(8)
    win.ed_update_url = LineEdit(upd_card)
    win.ed_update_url.setPlaceholderText(DEFAULT_UPDATE_URL)
    win.ed_update_url.editingFinished.connect(win._on_update_url_changed)
    win.upd_btn = PushButton(FIF.SYNC, "Перевірити", upd_card)
    win.upd_btn.clicked.connect(win._check_updates)
    ur.addWidget(win.ed_update_url, 1)
    ur.addWidget(win.upd_btn)
    uv.addLayout(ur)
    v.addWidget(upd_card)

    # Data folder card
    c_dir = SettingRowCard(FIF.FOLDER, "Папка даних та логів", "%APPDATA%\\ShieldKey_Quick")
    b_dir = PushButton("Відкрити", c_dir)
    b_dir.setFixedHeight(28)
    b_dir.clicked.connect(win._open_data_dir)
    c_dir.right_box.addWidget(b_dir)
    v.addWidget(c_dir)

    # Danger zone
    c_rm = SettingRowCard(FIF.DELETE, "Видалення програми", "Повне (з ключами) або часткове видалення")
    b_rm = PushButton("Видалити...", c_rm)
    b_rm.setFixedHeight(28)
    b_rm.clicked.connect(win._launch_uninstaller)
    c_rm.right_box.addWidget(b_rm)
    v.addWidget(c_rm)

    v.addStretch()
    return _wrap_scroll(page)
