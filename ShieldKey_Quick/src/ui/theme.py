import hashlib
import winreg
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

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


def is_taskbar_light() -> bool:
    """Return True when Windows 11 taskbar uses Light mode (SystemUsesLightTheme == 1)."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "SystemUsesLightTheme")
            return bool(val)
    except OSError:
        return False


def create_tray_icon() -> QIcon:
    """Create a crisp monochrome Windows 11 tray icon (shield + key) adapting to taskbar theme."""
    pm = QPixmap(64, 64)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)

    fg = QColor("#1b1b1b") if is_taskbar_light() else QColor("#f3f4f6")

    # Minimalist shield outline
    shield = QPainterPath()
    shield.moveTo(32, 6)
    shield.lineTo(54, 14)
    shield.lineTo(54, 31)
    shield.cubicTo(54, 46, 44, 54, 32, 59)
    shield.cubicTo(20, 54, 10, 46, 10, 31)
    shield.lineTo(10, 14)
    shield.closeSubpath()

    p.setBrush(Qt.NoBrush)
    p.setPen(QPen(fg, 4.5, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    p.drawPath(shield)

    # Inner key silhouette
    p.setPen(QPen(fg, 4.0, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    p.drawEllipse(25, 20, 14, 14)
    p.drawLine(32, 34, 32, 47)
    p.drawLine(32, 41, 38, 41)
    p.drawLine(32, 46, 36, 46)
    p.end()
    return QIcon(pm)
