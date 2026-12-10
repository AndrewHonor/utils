import hashlib
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap

TEXT_PRIMARY = "#f8fafc"
TEXT_SECONDARY = "#cbd5e1"
TEXT_MUTED = "#94a3b8"

ACCENT = "#60cdff"
SUCCESS = "#4ade80"
WARNING = "#fbbf24"
DANGER = "#fb7185"

AVATAR_PALETTE = [
    ("#60cdff", "rgba(96, 205, 255, 28)"),
    ("#4ade80", "rgba(74, 222, 128, 28)"),
    ("#a78bfa", "rgba(167, 139, 250, 28)"),
    ("#fbbf24", "rgba(251, 191, 36, 28)"),
    ("#f472b6", "rgba(244, 114, 182, 28)"),
    ("#2dd4bf", "rgba(45, 212, 191, 28)"),
    ("#818cf8", "rgba(129, 140, 248, 28)"),
    ("#fb923c", "rgba(251, 146, 60, 28)"),
]


def avatar_colors_for(name: str) -> tuple[str, str]:
    h = int(hashlib.md5(name.encode("utf-8")).hexdigest(), 16)
    return AVATAR_PALETTE[h % len(AVATAR_PALETTE)]


def create_tray_icon() -> QIcon:
    pm = QPixmap(64, 64)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)

    p.setBrush(QColor("#14161c"))
    p.setPen(QPen(QColor(ACCENT), 4))
    p.drawRoundedRect(3, 3, 58, 58, 14, 14)

    p.setBrush(Qt.NoBrush)
    p.setPen(QPen(QColor(ACCENT), 5))
    p.drawEllipse(14, 22, 18, 18)
    p.setBrush(QColor(ACCENT))
    p.setPen(Qt.NoPen)
    p.drawRoundedRect(30, 28, 21, 6, 3, 3)
    p.drawRoundedRect(41, 33, 5, 8, 2, 2)
    p.drawRoundedRect(47, 33, 4, 6, 2, 2)
    p.end()
    return QIcon(pm)
