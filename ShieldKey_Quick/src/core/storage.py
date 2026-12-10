import base64
import ctypes
import ctypes.wintypes
import hashlib
import json
import os
import secrets
import shutil
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

from core.logger import get_logger
from core.otp import normalize_algorithm, normalize_digits, normalize_period, normalize_secret
from core.vault_service import is_vault_service_available, vault_decrypt, vault_encrypt

log = get_logger("storage")

VAULT_MAGIC = b"SKV1"

LEGACY_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKUP_V2_FORMAT = "shieldkey-backup-v2"
BACKUP_V1_FORMAT = "tray2fa-backup-v1"
PBKDF2_ITERATIONS_V2 = 600_000


class StorageCorruptedError(RuntimeError):
    """Raised when accounts.dat cannot be decrypted or parsed to prevent silent data wipe."""


class MasterPasswordRequiredError(RuntimeError):
    """Raised when accounts.dat is protected by a master password and the vault is locked."""


class InvalidMasterPasswordError(ValueError):
    """Raised when the provided master password is incorrect."""


VAULT_PWD_FORMAT = "shieldkey-vault-v2-pwd"
_session_master_key: bytes | None = None
_session_salt: bytes | None = None
_session_iterations: int = PBKDF2_ITERATIONS_V2


def get_data_dir() -> str:
    """Store user data in %APPDATA%\\ShieldKey_Quick so updates never overwrite keys."""
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    path = os.path.join(base, "ShieldKey_Quick")
    os.makedirs(path, exist_ok=True)
    # One-time safe migration from previous Tray2FA folder if needed
    new_dat = os.path.join(path, "accounts.dat")
    if not os.path.exists(new_dat):
        for old_dat in (
            os.path.join(base, "Tray2FA", "accounts.dat"),
            os.path.join(LEGACY_APP_DIR, "accounts.dat"),
        ):
            if os.path.exists(old_dat):
                try:
                    shutil.copy2(old_dat, new_dat)
                    log.info("Migrated legacy accounts.dat from %s", old_dat)
                    break
                except OSError as e:
                    log.warning("Failed to migrate legacy accounts.dat: %s", e)
    return path


DATA_DIR = get_data_dir()
DATA_FILE = os.path.join(DATA_DIR, "accounts.dat")
DATA_BACKUP_FILE = os.path.join(DATA_DIR, "accounts.dat.bak")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")

_storage_locked_due_to_corruption = False


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _get_dpapi_entropy() -> bytes:
    """Application-specific DPAPI entropy to block generic DPAPI stealers."""
    user = os.environ.get("USERNAME", "")
    computer = os.environ.get("COMPUTERNAME", "")
    seed = f"ShieldKey_Quick::DPAPI::v2::{computer}::{user}".encode("utf-8")
    return hashlib.sha256(seed).digest()


def dpapi_encrypt(raw_bytes: bytes, entropy: bytes | None = None) -> bytes:
    if entropy is None:
        entropy = _get_dpapi_entropy()
    blob_in = DATA_BLOB(len(raw_bytes), ctypes.create_string_buffer(raw_bytes, len(raw_bytes)))
    blob_entropy = DATA_BLOB(len(entropy), ctypes.create_string_buffer(entropy, len(entropy))) if entropy else None
    blob_out = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        None,
        ctypes.byref(blob_entropy) if blob_entropy is not None else None,
        None,
        None,
        0,
        ctypes.byref(blob_out),
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def _dpapi_decrypt_raw(enc_bytes: bytes, entropy: bytes | None) -> bytes:
    blob_in = DATA_BLOB(len(enc_bytes), ctypes.create_string_buffer(enc_bytes, len(enc_bytes)))
    blob_entropy = DATA_BLOB(len(entropy), ctypes.create_string_buffer(entropy, len(entropy))) if entropy else None
    blob_out = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        ctypes.byref(blob_entropy) if blob_entropy is not None else None,
        None,
        None,
        0,
        ctypes.byref(blob_out),
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def dpapi_decrypt(enc_bytes: bytes) -> bytes:
    """Decrypt DPAPI blob using app entropy, with transparent fallback to legacy (no-entropy) blobs."""
    try:
        return _dpapi_decrypt_raw(enc_bytes, _get_dpapi_entropy())
    except OSError:
        return _dpapi_decrypt_raw(enc_bytes, None)


def _atomic_write_bytes(target_path: str, data: bytes, keep_backup: bool = False) -> None:
    tmp_path = f"{target_path}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if keep_backup and os.path.isfile(target_path):
            try:
                shutil.copy2(target_path, target_path + ".bak")
            except OSError as e:
                log.warning("Could not update backup file for %s: %s", target_path, e)
        os.replace(tmp_path, target_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _normalize_account(acc: dict) -> dict:
    return {
        "id": acc.get("id") or str(uuid.uuid4()),
        "name": str(acc.get("name") or "2FA").strip(),
        "desc": str(acc.get("desc") or "").strip(),
        "secret": normalize_secret(str(acc.get("secret") or "")),
        "group": str(acc.get("group") or "Загальне").strip() or "Загальне",
        "icon": str(acc.get("icon") or "").strip(),
        "pinned": bool(acc.get("pinned", False)),
        "digits": normalize_digits(acc.get("digits", 6)),
        "period": normalize_period(acc.get("period", 30)),
        "algorithm": normalize_algorithm(acc.get("algorithm", "SHA1")),
    }


def _decrypt_vault_payload(payload: dict, key: bytes) -> list[dict]:
    nonce = base64.b64decode(payload["nonce"])
    ciphertext = base64.b64decode(payload["data"])
    aad = VAULT_PWD_FORMAT.encode("ascii")
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as e:
        raise InvalidMasterPasswordError("Невірний майстер-пароль") from e
    data = json.loads(plaintext.decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError("Accounts payload is not a list")
    return [_normalize_account(a) for a in data if isinstance(a, dict)]


def _read_accounts_file(path: str, master_password: str | None = None) -> list[dict]:
    global _session_master_key, _session_salt, _session_iterations
    with open(path, "rb") as f:
        enc = f.read()
    if not enc:
        raise ValueError("Empty accounts file")
    if enc.startswith(VAULT_MAGIC):
        enc = vault_decrypt(enc[len(VAULT_MAGIC) :])
    raw = dpapi_decrypt(enc)
    data = json.loads(raw.decode("utf-8"))

    # Password-protected vault container inside DPAPI
    if isinstance(data, dict) and data.get("format") == VAULT_PWD_FORMAT:
        salt = base64.b64decode(data["salt"])
        iterations = int(data.get("iterations", PBKDF2_ITERATIONS_V2))
        if master_password is not None:
            key = _derive_aes_key_v2(master_password, salt, iterations)
            items = _decrypt_vault_payload(data, key)
            _session_master_key = key
            _session_salt = salt
            _session_iterations = iterations
            return items
        if _session_master_key is not None and _session_salt == salt:
            return _decrypt_vault_payload(data, _session_master_key)
        raise MasterPasswordRequiredError("База ключів захищена майстер-паролем")

    if not isinstance(data, list):
        raise ValueError("Accounts payload is not a list")
    return [_normalize_account(a) for a in data if isinstance(a, dict)]


def is_storage_corrupted() -> bool:
    return _storage_locked_due_to_corruption


def is_master_password_enabled() -> bool:
    """Return True if accounts.dat is currently encrypted with a master password."""
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE, "rb") as f:
                enc = f.read()
            if enc:
                data = json.loads(dpapi_decrypt(enc).decode("utf-8"))
                if isinstance(data, dict) and data.get("format") == VAULT_PWD_FORMAT:
                    return True
                return False
        except Exception:
            pass
    return bool(load_settings().get("master_password_enabled", False))


def is_vault_unlocked() -> bool:
    if not is_master_password_enabled():
        return True
    return _session_master_key is not None


def lock_vault() -> None:
    """Clear in-memory derived master key so the next open requires unlocking."""
    global _session_master_key, _session_salt
    _session_master_key = None
    _session_salt = None


def unlock_vault(password: str) -> list[dict]:
    """Unlock password-protected accounts.dat for the current session."""
    if not password:
        raise InvalidMasterPasswordError("Пароль не може бути порожнім")
    return load_accounts(master_password=password)


def enable_master_password(password: str, accounts: list[dict]) -> None:
    """Encrypt accounts.dat with a new master password (PBKDF2 + AES-256-GCM inside DPAPI)."""
    global _session_master_key, _session_salt, _session_iterations
    if not password:
        raise ValueError("Пароль не може бути порожнім")
    salt = secrets.token_bytes(16)
    key = _derive_aes_key_v2(password, salt, PBKDF2_ITERATIONS_V2)
    _session_master_key = key
    _session_salt = salt
    _session_iterations = PBKDF2_ITERATIONS_V2
    save_accounts(accounts)
    s = load_settings()
    s["master_password_enabled"] = True
    save_settings(s)


def disable_master_password(accounts: list[dict]) -> None:
    """Switch accounts.dat back to DPAPI-only (with app entropy) protection."""
    global _session_master_key, _session_salt
    _session_master_key = None
    _session_salt = None
    save_accounts(accounts)
    s = load_settings()
    s["master_password_enabled"] = False
    save_settings(s)


def load_accounts(master_password: str | None = None) -> list[dict]:
    """Load accounts from DPAPI storage with automatic .bak fallback and corruption protection."""
    global _storage_locked_due_to_corruption
    if not os.path.exists(DATA_FILE):
        _storage_locked_due_to_corruption = False
        return []

    try:
        items = _read_accounts_file(DATA_FILE, master_password=master_password)
        _storage_locked_due_to_corruption = False
        return items
    except (MasterPasswordRequiredError, InvalidMasterPasswordError):
        raise
    except Exception as primary_err:
        log.error("Primary accounts.dat failed to load: %s", primary_err)
        if os.path.isfile(DATA_BACKUP_FILE):
            try:
                items = _read_accounts_file(DATA_BACKUP_FILE, master_password=master_password)
                log.warning("Recovered %d accounts from accounts.dat.bak", len(items))
                _storage_locked_due_to_corruption = False
                return items
            except (MasterPasswordRequiredError, InvalidMasterPasswordError):
                raise
            except Exception as bak_err:
                log.error("Backup accounts.dat.bak also failed to load: %s", bak_err)
        _storage_locked_due_to_corruption = True
        raise StorageCorruptedError(
            "Не вдалося розшифрувати базу ключів accounts.dat. "
            "Запис заблоковано, щоб уникнути втрати даних."
        ) from primary_err


def save_accounts(accounts: list[dict], force: bool = False) -> None:
    """Atomically encrypt and save accounts, preserving a .bak copy."""
    global _storage_locked_due_to_corruption
    if _storage_locked_due_to_corruption and not force:
        raise StorageCorruptedError(
            "Запис заблоковано через пошкодження accounts.dat. "
            "Відновіть файл з бекапу або перемістіть пошкоджений файл."
        )
    normalized = [_normalize_account(a) for a in accounts]
    raw = json.dumps(normalized, ensure_ascii=False, indent=2).encode("utf-8")

    if _session_master_key is not None and _session_salt is not None:
        nonce = secrets.token_bytes(12)
        aad = VAULT_PWD_FORMAT.encode("ascii")
        ciphertext = AESGCM(_session_master_key).encrypt(nonce, raw, aad)
        container = {
            "format": VAULT_PWD_FORMAT,
            "kdf": "pbkdf2-sha256",
            "iterations": _session_iterations,
            "salt": base64.b64encode(_session_salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "data": base64.b64encode(ciphertext).decode("ascii"),
        }
        payload_bytes = json.dumps(container, indent=2).encode("utf-8")
    else:
        payload_bytes = raw

    encrypted = dpapi_encrypt(payload_bytes)
    if is_vault_service_available():
        encrypted = VAULT_MAGIC + vault_encrypt(encrypted)
    _atomic_write_bytes(DATA_FILE, encrypted, keep_backup=True)
    _storage_locked_due_to_corruption = False


DEFAULT_SETTINGS = {
    "auto_clear_clipboard": True,
    "clear_clipboard_seconds": 30,
    "autostart": False,
    "allow_auto_online_icons": False,
    "hotkey": "Ctrl+Alt+2",
    "update_url": "https://raw.githubusercontent.com/AndrewHonor/utils/main/ShieldKey_Quick/version.json",
}


def load_settings() -> dict:
    s = dict(DEFAULT_SETTINGS)
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                s.update(data)
        except Exception as e:
            log.warning("Failed to load settings.json: %s", e)
    return s


def save_settings(settings: dict) -> None:
    s = dict(DEFAULT_SETTINGS)
    s.update(settings)
    raw = json.dumps(s, ensure_ascii=False, indent=2).encode("utf-8")
    _atomic_write_bytes(SETTINGS_FILE, raw, keep_backup=False)


# --- Password-protected portable backup ---
# v2: PBKDF2-HMAC-SHA256 (600k iterations) + AES-256-GCM (authenticated encryption).
# v1: Legacy read-only fallback for existing tray2fa-backup-v1 files.

def _derive_aes_key_v2(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS_V2) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def export_encrypted_backup(path: str, accounts: list[dict], password: str) -> None:
    if not password:
        raise ValueError("Пароль не може бути порожнім")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _derive_aes_key_v2(password, salt, PBKDF2_ITERATIONS_V2)
    plaintext = json.dumps([_normalize_account(a) for a in accounts], ensure_ascii=False).encode("utf-8")
    aad = BACKUP_V2_FORMAT.encode("ascii")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    payload = {
        "format": BACKUP_V2_FORMAT,
        "kdf": "pbkdf2-sha256",
        "iterations": PBKDF2_ITERATIONS_V2,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "data": base64.b64encode(ciphertext).decode("ascii"),
    }
    raw = json.dumps(payload, indent=2).encode("utf-8")
    _atomic_write_bytes(path, raw, keep_backup=False)


def _import_v1_legacy(payload: dict, password: str) -> list[dict]:
    salt = base64.b64decode(payload["salt"])
    nonce = base64.b64decode(payload["nonce"])
    mac = base64.b64decode(payload["mac"])
    ciphertext = base64.b64decode(payload["data"])
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    expected_mac = hashlib.sha256(mac_key + salt + nonce + ciphertext).digest()
    if not secrets.compare_digest(mac, expected_mac):
        raise ValueError("Невірний пароль або пошкоджений файл")
    out = bytearray()
    counter = 0
    while len(out) < len(ciphertext):
        out.extend(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, out[: len(ciphertext)]))
    data = json.loads(plaintext.decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError("Пошкоджені дані бекапу")
    return [_normalize_account(a) for a in data if isinstance(a, dict)]


def import_encrypted_backup(path: str, password: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as f:
        payload = json.load(f)
    fmt = payload.get("format")
    if fmt == BACKUP_V1_FORMAT:
        return _import_v1_legacy(payload, password)
    if fmt != BACKUP_V2_FORMAT:
        raise ValueError("Невідомий формат бекапу")

    salt = base64.b64decode(payload["salt"])
    nonce = base64.b64decode(payload["nonce"])
    ciphertext = base64.b64decode(payload["data"])
    iterations = int(payload.get("iterations", PBKDF2_ITERATIONS_V2))
    key = _derive_aes_key_v2(password, salt, iterations)
    aad = BACKUP_V2_FORMAT.encode("ascii")
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as e:
        raise ValueError("Невірний пароль або пошкоджений файл") from e

    data = json.loads(plaintext.decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError("Пошкоджені дані бекапу")
    return [_normalize_account(a) for a in data if isinstance(a, dict)]
