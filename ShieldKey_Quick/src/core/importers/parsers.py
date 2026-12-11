"""Universal file importers (2FAS, Aegis, Bitwarden, KeePassXC, Ente Auth, Raivo, ShieldKey)."""

from __future__ import annotations

import base64
import csv
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from core.backup import import_encrypted_backup
from core.importers.qr import decode_qr_from_file, parse_qr_payload
from core.otp import (
    is_valid_secret,
    normalize_algorithm,
    normalize_digits,
    normalize_period,
    normalize_secret,
)

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".webp", ".gif"}


class ImportPasswordRequiredError(RuntimeError):
    """Raised when an import file is encrypted and requires a password."""


def _parse_2fas_services(services: list, groups_map: dict) -> list[dict]:
    result: list[dict] = []
    for svc in services:
        if not isinstance(svc, dict):
            continue
        secret = normalize_secret(svc.get("secret", ""))
        if not is_valid_secret(secret):
            continue
        otp_info = svc.get("otp") if isinstance(svc.get("otp"), dict) else {}
        name = svc.get("name") or otp_info.get("issuer") or "2FAS"
        desc = (otp_info.get("account") or "").strip()
        if not desc:
            lbl = (otp_info.get("label") or "").strip()
            if ":" in lbl:
                desc = lbl.rsplit(":", 1)[1].strip()
            elif lbl and lbl.lower() != name.lower():
                desc = lbl
        gid = svc.get("groupId")
        group = groups_map.get(gid, "2FAS") if gid else "2FAS"
        result.append(
            {
                "name": name,
                "desc": desc,
                "secret": secret,
                "group": group,
                "icon": "",
                "digits": normalize_digits(otp_info.get("digits", 6)),
                "period": normalize_period(otp_info.get("period", 30)),
                "algorithm": normalize_algorithm(otp_info.get("algorithm", "SHA1")),
            }
        )
    return result


def parse_2fas_file(path: str, password: str | None = None) -> list[dict]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    groups_map = {g.get("id"): g.get("name", "2FAS") for g in data.get("groups", []) if isinstance(g, dict)}
    if data.get("servicesEncrypted"):
        if not password:
            raise ImportPasswordRequiredError("Файл 2FAS зашифрований — потрібен пароль")
        parts = str(data["servicesEncrypted"]).split(":")
        if len(parts) != 3:
            raise ValueError("Некоректний формат зашифрованого файлу 2FAS")
        ct, salt, iv = (base64.b64decode(p) for p in parts)
        key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=10_000).derive(
            password.encode("utf-8")
        )
        try:
            plaintext = AESGCM(key).decrypt(iv, ct, None)
        except Exception as e:
            raise ValueError("Невірний пароль від файлу 2FAS") from e
        services = json.loads(plaintext.decode("utf-8"))
        return _parse_2fas_services(services if isinstance(services, list) else [], groups_map)
    return _parse_2fas_services(data.get("services", []), groups_map)


def parse_aegis_json(data: dict, password: str | None = None) -> list[dict]:
    db = data.get("db")
    if isinstance(db, str):
        if not password:
            raise ImportPasswordRequiredError("Файл Aegis зашифрований — потрібен пароль")
        header = data.get("header") or {}
        master_key: bytes | None = None
        for slot in header.get("slots") or []:
            if not isinstance(slot, dict) or slot.get("type") != 1:
                continue
            try:
                salt = bytes.fromhex(slot["salt"])
                slot_key = Scrypt(salt=salt, length=32, n=int(slot["n"]), r=int(slot["r"]), p=int(slot["p"])).derive(
                    password.encode("utf-8")
                )
                kp = slot["key_params"]
                master_key = AESGCM(slot_key).decrypt(
                    bytes.fromhex(kp["nonce"]), bytes.fromhex(slot["key"]) + bytes.fromhex(kp["tag"]), None
                )
                break
            except Exception:
                continue
        if master_key is None:
            raise ValueError("Невірний пароль від файлу Aegis")
        params = header.get("params") or {}
        try:
            db = json.loads(
                AESGCM(master_key)
                .decrypt(bytes.fromhex(params["nonce"]), base64.b64decode(db) + bytes.fromhex(params["tag"]), None)
                .decode("utf-8")
            )
        except Exception as e:
            raise ValueError("Не вдалося розшифрувати базу Aegis") from e

    if not isinstance(db, dict):
        return []
    result: list[dict] = []
    for entry in db.get("entries", []):
        if not isinstance(entry, dict) or str(entry.get("type", "totp")).lower() != "totp":
            continue
        info = entry.get("info") or {}
        secret = normalize_secret(str(info.get("secret") or ""))
        if not is_valid_secret(secret):
            continue
        issuer = str(entry.get("issuer") or "").strip()
        name = str(entry.get("name") or "").strip()
        groups = entry.get("groups") or []
        group = str(groups[0]).strip() if groups else "Aegis"
        result.append(
            {
                "name": issuer or name or "Aegis",
                "desc": name if (issuer and name and issuer.lower() != name.lower()) else "",
                "secret": secret,
                "group": group or "Aegis",
                "icon": "",
                "digits": normalize_digits(info.get("digits", 6)),
                "period": normalize_period(info.get("period", 30)),
                "algorithm": normalize_algorithm(info.get("algo", "SHA1")),
            }
        )
    return result


def parse_bitwarden_json(data: dict) -> list[dict]:
    folders = {f.get("id"): str(f.get("name") or "Bitwarden") for f in data.get("folders", []) if isinstance(f, dict)}
    result: list[dict] = []
    for item in data.get("items", []):
        if not isinstance(item, dict) or not isinstance(item.get("login"), dict):
            continue
        login = item["login"]
        totp_raw = str(login.get("totp") or "").strip()
        if not totp_raw:
            continue
        parsed_list = parse_qr_payload(totp_raw)
        if not parsed_list:
            continue
        acc = parsed_list[0]
        if item.get("name"):
            acc["name"] = str(item["name"]).strip()
        if login.get("username") and not acc.get("desc"):
            acc["desc"] = str(login["username"]).strip()
        fid = item.get("folderId")
        acc["group"] = folders.get(fid, "Bitwarden") if fid else "Bitwarden"
        result.append(acc)
    return result


def parse_raivo_json(data: list) -> list[dict]:
    result: list[dict] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        secret = normalize_secret(str(item.get("secret") or ""))
        if not is_valid_secret(secret):
            continue
        issuer = str(item.get("issuer") or "").strip()
        account = str(item.get("account") or "").strip()
        result.append(
            {
                "name": issuer or account or "Raivo",
                "desc": account if (issuer and account and issuer.lower() != account.lower()) else "",
                "secret": secret,
                "group": "Raivo",
                "icon": "",
                "digits": normalize_digits(item.get("digits", 6)),
                "period": normalize_period(item.get("timer", 30)),
                "algorithm": normalize_algorithm(item.get("algorithm", "SHA1")),
            }
        )
    return result


def parse_csv_file(path: str) -> tuple[list[dict], str]:
    result: list[dict] = []
    source = "CSV"
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = [c.strip().lower() for c in (reader.fieldnames or [])]
        if "login_totp" in fieldnames:
            source = "Bitwarden CSV"
        elif "totp" in fieldnames or "totp seed" in fieldnames:
            source = "KeePassXC CSV"
        for row in reader:
            low = {str(k).strip().lower(): str(v or "").strip() for k, v in row.items() if k is not None}
            totp_raw = low.get("login_totp") or low.get("totp") or low.get("totp seed") or low.get("secret") or ""
            if not totp_raw:
                continue
            parsed_list = parse_qr_payload(totp_raw)
            if not parsed_list:
                continue
            acc = parsed_list[0]
            acc["name"] = low.get("name") or low.get("title") or acc.get("name") or source
            acc["desc"] = low.get("login_username") or low.get("username") or acc.get("desc") or ""
            group = low.get("folder") or low.get("group") or source
            acc["group"] = (group.rsplit("/", 1)[-1].strip() or source) if "/" in group else group
            result.append(acc)
    return result, source


def parse_text_uris_file(path: str) -> list[dict]:
    result: list[dict] = []
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                result.extend(parse_qr_payload(line))
    return result


def import_from_file(path: str, password: str | None = None) -> tuple[list[dict], str]:
    ext = os.path.splitext(path)[1].lower()
    if ext in IMAGE_EXTENSIONS:
        return decode_qr_from_file(path), "QR-зображення"
    if ext == ".2fas":
        return parse_2fas_file(path, password=password), "2FAS"
    if ext == ".csv":
        return parse_csv_file(path)
    if ext == ".txt":
        return parse_text_uris_file(path), "Ente / URI-список"
    if ext in (".sk2fa", ".t2fa"):
        if not password:
            raise ImportPasswordRequiredError("Файл бекапу зашифрований — потрібен пароль")
        return import_encrypted_backup(path, password), "ShieldKey бекап"

    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)

    if isinstance(data, dict):
        fmt = str(data.get("format") or "")
        if fmt in ("shieldkey-backup-v2", "tray2fa-backup-v1"):
            if not password:
                raise ImportPasswordRequiredError("Файл бекапу зашифрований — потрібен пароль")
            return import_encrypted_backup(path, password), "ShieldKey бекап"
        if "services" in data or "servicesEncrypted" in data:
            return parse_2fas_file(path, password=password), "2FAS"
        if "db" in data and "header" in data:
            return parse_aegis_json(data, password=password), "Aegis"
        if "items" in data and isinstance(data.get("items"), list):
            return parse_bitwarden_json(data), "Bitwarden"
    elif isinstance(data, list):
        return parse_raivo_json(data), "Raivo / JSON"

    raise ValueError("Непідтримуваний формат файлу імпорту")
