"""Password-protected portable backup (.sk2fa v2 + legacy .t2fa v1)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from core.logger import get_logger
from core.otp import normalize_algorithm, normalize_digits, normalize_period, normalize_secret

log = get_logger("backup")

BACKUP_V2_FORMAT = "shieldkey-backup-v2"
BACKUP_V1_FORMAT = "tray2fa-backup-v1"
PBKDF2_ITERATIONS_V2 = 600_000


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


def normalize_account(acc: dict) -> dict:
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
    plaintext = json.dumps([normalize_account(a) for a in accounts], ensure_ascii=False).encode("utf-8")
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
    return [normalize_account(a) for a in data if isinstance(a, dict)]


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
    return [normalize_account(a) for a in data if isinstance(a, dict)]
