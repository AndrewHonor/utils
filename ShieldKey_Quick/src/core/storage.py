"""Account vault storage, settings persistence, and sequential schema migrations."""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.backup import (  # noqa: F401
    BACKUP_V1_FORMAT,
    BACKUP_V2_FORMAT,
    PBKDF2_ITERATIONS_V2,
    _atomic_write_bytes,
    _derive_aes_key_v2,
    export_encrypted_backup,
    import_encrypted_backup,
    normalize_account as _normalize_account,
)
from core.dpapi import (  # noqa: F401
    DATA_BLOB,
    _dpapi_decrypt_raw,
    _get_dpapi_entropy,
    dpapi_decrypt,
    dpapi_encrypt,
)
from core.logger import get_logger
from core.vault_client import is_vault_service_available, vault_decrypt, vault_encrypt

log = get_logger("storage")

VAULT_MAGIC = b"SKV1"
DATA_SCHEMA_VERSION = 2
LEGACY_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VAULT_PWD_FORMAT = "shieldkey-vault-v2-pwd"


class StorageCorruptedError(RuntimeError):
    """Raised when accounts.dat cannot be decrypted or parsed to prevent silent data wipe."""


class MasterPasswordRequiredError(RuntimeError):
    """Raised when accounts.dat is protected by a master password and the vault is locked."""


class InvalidMasterPasswordError(ValueError):
    """Raised when the provided master password is incorrect."""


_session_master_key: bytes | None = None
_session_salt: bytes | None = None
_session_iterations: int = PBKDF2_ITERATIONS_V2
_storage_locked_due_to_corruption = False


def get_data_dir() -> str:
    """Store user data in %APPDATA%\\ShieldKey_Quick so updates never overwrite keys."""
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    path = os.path.join(base, "ShieldKey_Quick")
    os.makedirs(path, exist_ok=True)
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

DEFAULT_SETTINGS = {
    "schema_version": DATA_SCHEMA_VERSION,
    "auto_clear_clipboard": True,
    "clear_clipboard_seconds": 30,
    "autostart": False,
    "allow_auto_online_icons": False,
    "use_ntp_time": False,
    "show_codes": True,
    "hotkey_only": False,
    "hotkey": "Ctrl+Alt+2",
    "update_url": "https://api.github.com/repos/AndrewHonor/utils/releases",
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

    if isinstance(data, dict) and data.get("format") == VAULT_PWD_FORMAT:
        salt = base64.b64decode(data["salt"])
        iterations = int(data.get("iterations", PBKDF2_ITERATIONS_V2))
        if master_password is not None:
            key = _derive_aes_key_v2(master_password, salt, iterations)
            items = _decrypt_vault_payload(data, key)
            _session_master_key, _session_salt, _session_iterations = key, salt, iterations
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
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE, "rb") as f:
                enc = f.read()
            if enc:
                if enc.startswith(VAULT_MAGIC):
                    enc = vault_decrypt(enc[len(VAULT_MAGIC) :])
                data = json.loads(dpapi_decrypt(enc).decode("utf-8"))
                return isinstance(data, dict) and data.get("format") == VAULT_PWD_FORMAT
        except Exception:
            pass
    return False


def is_vault_unlocked() -> bool:
    return (not is_master_password_enabled()) or (_session_master_key is not None)


def lock_vault() -> None:
    global _session_master_key, _session_salt
    _session_master_key = None
    _session_salt = None


def unlock_vault(password: str) -> list[dict]:
    if not password:
        raise InvalidMasterPasswordError("Пароль не може бути порожнім")
    return load_accounts(master_password=password)


def enable_master_password(password: str, accounts: list[dict]) -> None:
    global _session_master_key, _session_salt, _session_iterations
    if not password:
        raise ValueError("Пароль не може бути порожнім")
    salt = secrets.token_bytes(16)
    _session_master_key = _derive_aes_key_v2(password, salt, PBKDF2_ITERATIONS_V2)
    _session_salt = salt
    _session_iterations = PBKDF2_ITERATIONS_V2
    save_accounts(accounts)


def disable_master_password(accounts: list[dict]) -> None:
    global _session_master_key, _session_salt
    _session_master_key = None
    _session_salt = None
    save_accounts(accounts)


def load_accounts(master_password: str | None = None) -> list[dict]:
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
    global _storage_locked_due_to_corruption
    if _storage_locked_due_to_corruption and not force:
        raise StorageCorruptedError(
            "Запис заблоковано через пошкодження accounts.dat. "
            "Відновіть файл з бекапу або перемістіть пошкоджений файл."
        )
    raw = json.dumps([_normalize_account(a) for a in accounts], ensure_ascii=False, indent=2).encode("utf-8")
    if _session_master_key is not None and _session_salt is not None:
        nonce = secrets.token_bytes(12)
        ct = AESGCM(_session_master_key).encrypt(nonce, raw, VAULT_PWD_FORMAT.encode("ascii"))
        container = {
            "format": VAULT_PWD_FORMAT,
            "kdf": "pbkdf2-sha256",
            "iterations": _session_iterations,
            "salt": base64.b64encode(_session_salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "data": base64.b64encode(ct).decode("ascii"),
        }
        payload_bytes = json.dumps(container, indent=2).encode("utf-8")
    else:
        payload_bytes = raw

    encrypted = dpapi_encrypt(payload_bytes)
    if is_vault_service_available():
        encrypted = VAULT_MAGIC + vault_encrypt(encrypted)
    _atomic_write_bytes(DATA_FILE, encrypted, keep_backup=True)
    _storage_locked_due_to_corruption = False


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


def run_data_migrations() -> None:
    """Run sequential, idempotent data/settings migrations across skipped versions with pre-backup."""
    if not os.path.exists(SETTINGS_FILE) and not os.path.exists(DATA_FILE):
        return
    raw_settings: dict = {}
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                raw_settings = loaded
        except Exception as e:
            log.warning("Could not read settings.json during migration check: %s", e)

    current_ver = int(raw_settings.get("schema_version") or 1)
    if current_ver >= DATA_SCHEMA_VERSION:
        return

    log.info("Starting data migration from schema v%d to v%d", current_ver, DATA_SCHEMA_VERSION)
    for src_path in (DATA_FILE, SETTINGS_FILE):
        if os.path.isfile(src_path):
            snap = f"{src_path}.pre_migrate_v{current_ver}.bak"
            if not os.path.exists(snap):
                try:
                    shutil.copy2(src_path, snap)
                except OSError as e:
                    log.warning("Failed to create pre-migration snapshot for %s: %s", src_path, e)

    try:
        settings = load_settings()
        if current_ver < 2:
            old_url = str(settings.get("update_url") or "")
            if "raw.githubusercontent.com/AndrewHonor/utils/" in old_url and old_url.endswith("version.json"):
                settings["update_url"] = DEFAULT_SETTINGS["update_url"]
            if os.path.isfile(DATA_FILE):
                save_accounts(load_accounts())
        settings["schema_version"] = DATA_SCHEMA_VERSION
        save_settings(settings)
        log.info("Data migration to schema v%d completed successfully", DATA_SCHEMA_VERSION)
    except Exception as e:
        log.error("Data migration failed (pre-migration backups preserved): %s", e)
