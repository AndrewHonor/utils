import ctypes
import ctypes.wintypes
from PySide6.QtCore import QAbstractNativeEventFilter, QObject, Signal

from core.logger import get_logger

log = get_logger("hotkeys")

WM_HOTKEY = 0x0312
MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
MOD_WIN = 0x0008
MOD_NOREPEAT = 0x4000

DEFAULT_HOTKEY = "Ctrl+Alt+2"

# Supported Virtual Key codes -> canonical display name
VK_TO_NAME: dict[int, str] = {
    **{code: chr(code) for code in range(0x30, 0x3A)},  # 0-9
    **{code: chr(code) for code in range(0x41, 0x5B)},  # A-Z
    **{0x70 + i: f"F{i + 1}" for i in range(12)},        # F1-F12
    0x20: "Space",
    0x09: "Tab",
    0xC0: "`",
    0xBD: "-",
    0xBB: "=",
    0xDB: "[",
    0xDD: "]",
    0xDC: "\\",
    0xBA: ";",
    0xDE: "'",
    0xBC: ",",
    0xBE: ".",
    0xBF: "/",
    0x2D: "Insert",
    0x24: "Home",
    0x23: "End",
    0x21: "PageUp",
    0x22: "PageDown",
}
NAME_TO_VK: dict[str, int] = {name.upper(): vk for vk, name in VK_TO_NAME.items()}

MODIFIER_VKS = {
    0x10, 0x11, 0x12,  # Shift, Ctrl, Alt
    0xA0, 0xA1,        # LShift, RShift
    0xA2, 0xA3,        # LCtrl, RCtrl
    0xA4, 0xA5,        # LAlt, RAlt
    0x5B, 0x5C,        # LWin, RWin
}

# Dangerous system hotkeys we must never hijack
FORBIDDEN_HOTKEYS: set[tuple[int, int]] = {
    (MOD_ALT, 0x73),                # Alt+F4
    (MOD_WIN, 0x4C),                # Win+L
    (MOD_CONTROL | MOD_ALT, 0x2E),  # Ctrl+Alt+Del
}


def vk_to_name(vk: int) -> str | None:
    return VK_TO_NAME.get(vk)


def is_forbidden_hotkey(modifiers: int, vk: int) -> bool:
    clean_mod = modifiers & (MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_WIN)
    return (clean_mod, vk) in FORBIDDEN_HOTKEYS


def format_hotkey(modifiers: int, vk: int) -> str:
    parts: list[str] = []
    if modifiers & MOD_CONTROL:
        parts.append("Ctrl")
    if modifiers & MOD_ALT:
        parts.append("Alt")
    if modifiers & MOD_SHIFT:
        parts.append("Shift")
    if modifiers & MOD_WIN:
        parts.append("Win")
    key_name = VK_TO_NAME.get(vk)
    if not key_name:
        raise ValueError(f"Непідтримувана клавіша (VK=0x{vk:02X})")
    parts.append(key_name)
    return "+".join(parts)


def parse_hotkey(hotkey_str: str) -> tuple[int, int]:
    """Parse canonical hotkey string like 'Ctrl+Alt+2' into (modifiers_with_norepeat, vk)."""
    if not hotkey_str or not isinstance(hotkey_str, str):
        raise ValueError("Порожня комбінація клавіш")
    tokens = [t.strip() for t in hotkey_str.split("+") if t.strip()]
    if len(tokens) < 2:
        raise ValueError("Потрібен хоча б один модифікатор (Ctrl/Alt/Shift/Win) і клавіша")

    mods = 0
    vk: int | None = None
    for tok in tokens:
        up = tok.upper()
        if up in ("CTRL", "CONTROL"):
            mods |= MOD_CONTROL
        elif up == "ALT":
            mods |= MOD_ALT
        elif up == "SHIFT":
            mods |= MOD_SHIFT
        elif up in ("WIN", "META", "SUPER"):
            mods |= MOD_WIN
        elif up in NAME_TO_VK:
            if vk is not None:
                raise ValueError("Дозволена лише одна основна клавіша")
            vk = NAME_TO_VK[up]
        else:
            raise ValueError(f"Невідома клавіша: {tok}")

    if mods == 0 or vk is None:
        raise ValueError("Потрібен модифікатор і основна клавіша")
    if is_forbidden_hotkey(mods, vk):
        raise ValueError("Ця системна комбінація заборонена")
    return mods | MOD_NOREPEAT, vk


class GlobalHotkeyFilter(QAbstractNativeEventFilter, QObject):
    triggered = Signal()

    def __init__(self, hotkey_id: int = 1) -> None:
        QAbstractNativeEventFilter.__init__(self)
        QObject.__init__(self)
        self.hotkey_id = hotkey_id
        self._registered = False
        self.current_hotkey: str = DEFAULT_HOTKEY

    @property
    def is_registered(self) -> bool:
        return self._registered

    def register(self, modifiers: int | None = None, vk: int | None = None, hotkey_str: str | None = None) -> bool:
        if hotkey_str is not None:
            modifiers, vk = parse_hotkey(hotkey_str)
            label = format_hotkey(modifiers, vk)
        elif modifiers is not None and vk is not None:
            label = format_hotkey(modifiers, vk)
        else:
            modifiers, vk = parse_hotkey(self.current_hotkey)
            label = self.current_hotkey

        self.unregister()
        ok = bool(ctypes.windll.user32.RegisterHotKey(None, self.hotkey_id, modifiers, vk))
        self._registered = ok
        if ok:
            self.current_hotkey = label
            log.info("Registered global hotkey %s", label)
        else:
            log.warning("Failed to register global hotkey %s (already in use by another app?)", label)
        return ok

    def unregister(self) -> None:
        if self._registered:
            ctypes.windll.user32.UnregisterHotKey(None, self.hotkey_id)
            self._registered = False

    def nativeEventFilter(self, eventType, message):
        if eventType in (b"windows_generic_MSG", b"windows_dispatcher_MSG"):
            msg = ctypes.wintypes.MSG.from_address(int(message))
            if msg.message == WM_HOTKEY and msg.wParam == self.hotkey_id:
                self.triggered.emit()
                return True, 0
        return False, 0
