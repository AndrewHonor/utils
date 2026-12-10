import base64
import hashlib
import json
import urllib.parse

import pyotp
import zxingcpp
from PIL import Image, ImageGrab

from core.logger import get_logger
from core.otp import (
    is_valid_secret,
    normalize_algorithm,
    normalize_digits,
    normalize_period,
    normalize_secret,
)

log = get_logger("importers")

_GMIG_ALGORITHMS = {1: "SHA1", 2: "SHA256", 3: "SHA512"}
_GMIG_DIGITS = {1: 6, 2: 8}


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    res, shift = 0, 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return res, pos


def parse_google_migration(uri: str) -> list[dict]:
    parsed = urllib.parse.urlparse(uri)
    qs = urllib.parse.parse_qs(parsed.query)
    raw_b64 = qs.get("data", [""])[0]
    if not raw_b64:
        return []
    raw_b64 += "=" * (-len(raw_b64) % 4)
    data = base64.b64decode(raw_b64)

    accounts: list[dict] = []
    pos = 0
    while pos < len(data):
        tag, pos = _read_varint(data, pos)
        field, wire = tag >> 3, tag & 7
        if wire == 2:
            length, pos = _read_varint(data, pos)
            chunk = data[pos : pos + length]
            pos += length
            if field == 1:
                secret_bytes, name, issuer = b"", "", ""
                alg_code, digits_code = 1, 1
                p2 = 0
                while p2 < len(chunk):
                    t2, p2 = _read_varint(chunk, p2)
                    f2, w2 = t2 >> 3, t2 & 7
                    if w2 == 2:
                        l2, p2 = _read_varint(chunk, p2)
                        val = chunk[p2 : p2 + l2]
                        p2 += l2
                        if f2 == 1:
                            secret_bytes = val
                        elif f2 == 2:
                            name = val.decode("utf-8", errors="ignore")
                        elif f2 == 3:
                            issuer = val.decode("utf-8", errors="ignore")
                    elif w2 == 0:
                        v2, p2 = _read_varint(chunk, p2)
                        if f2 == 4:
                            alg_code = v2
                        elif f2 == 5:
                            digits_code = v2
                if secret_bytes:
                    b32 = base64.b32encode(secret_bytes).decode("ascii").rstrip("=")
                    svc_name = issuer or name or "Google 2FA"
                    desc = name if (issuer and name and issuer != name) else ""
                    accounts.append(
                        {
                            "name": svc_name,
                            "desc": desc,
                            "secret": b32,
                            "group": "Google",
                            "icon": "",
                            "digits": _GMIG_DIGITS.get(digits_code, 6),
                            "period": 30,
                            "algorithm": _GMIG_ALGORITHMS.get(alg_code, "SHA1"),
                        }
                    )
        elif wire == 0:
            _, pos = _read_varint(data, pos)
    return accounts


def parse_2fas_file(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    groups_map = {g.get("id"): g.get("name", "2FAS") for g in data.get("groups", []) if isinstance(g, dict)}
    result: list[dict] = []
    for svc in data.get("services", []):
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


def _digest_to_name(digest_fn) -> str:
    if digest_fn is hashlib.sha256:
        return "SHA256"
    if digest_fn is hashlib.sha512:
        return "SHA512"
    return "SHA1"


def parse_qr_payload(payload: str) -> list[dict]:
    text = (payload or "").strip()
    if not text:
        return []
    if text.lower().startswith("otpauth-migration://"):
        return parse_google_migration(text)
    if text.lower().startswith("otpauth://"):
        try:
            totp = pyotp.parse_uri(text)
            svc_name = totp.issuer or totp.name or "2FA"
            desc = totp.name if (totp.issuer and totp.name and totp.issuer != totp.name) else ""
            return [
                {
                    "name": svc_name,
                    "desc": desc,
                    "secret": normalize_secret(totp.secret),
                    "group": "Загальне",
                    "icon": "",
                    "digits": normalize_digits(getattr(totp, "digits", 6)),
                    "period": normalize_period(getattr(totp, "interval", 30)),
                    "algorithm": _digest_to_name(getattr(totp, "digest", hashlib.sha1)),
                }
            ]
        except Exception as e:
            log.warning("Failed to parse otpauth URI: %s", e)
            return []
    if is_valid_secret(text):
        return [
            {
                "name": "",
                "desc": "",
                "secret": normalize_secret(text),
                "group": "Загальне",
                "icon": "",
                "digits": 6,
                "period": 30,
                "algorithm": "SHA1",
            }
        ]
    return []


def decode_qrs_from_pil(image: Image.Image) -> list[str]:
    """Decode one or more QR codes from a PIL Image using lightweight zxing-cpp."""
    rgb = image.convert("RGB")
    results = zxingcpp.read_barcodes(rgb, formats=zxingcpp.BarcodeFormat.QRCode)
    return [r.text for r in results if r.valid and r.text]


def decode_qr_from_pil(image: Image.Image) -> str | None:
    texts = decode_qrs_from_pil(image)
    return texts[0] if texts else None


def decode_qr_from_file(path: str) -> list[dict]:
    with Image.open(path) as img:
        texts = decode_qrs_from_pil(img)
    items: list[dict] = []
    for raw in texts:
        items.extend(parse_qr_payload(raw))
    return items


def decode_qr_from_clipboard() -> tuple[list[dict], str | None]:
    try:
        clip = ImageGrab.grabclipboard()
    except Exception:
        clip = None
    if not isinstance(clip, Image.Image):
        return [], "У буфері обміну немає зображення."
    texts = decode_qrs_from_pil(clip)
    if not texts:
        return [], "QR-код на зображенні не розпізнано."
    items: list[dict] = []
    for raw in texts:
        items.extend(parse_qr_payload(raw))
    if not items:
        return [], "QR-код не містить 2FA ключа."
    return items, None


def decode_qr_from_screen() -> tuple[list[dict], str | None]:
    """Capture all displays and scan for 2FA QR codes directly on screen (no webcam needed)."""
    try:
        shot = ImageGrab.grab(all_screens=True)
    except Exception as e:
        log.warning("Screen capture failed: %s", e)
        return [], "Не вдалося захопити екран."
    texts = decode_qrs_from_pil(shot)
    if not texts:
        return [], "QR-код на екрані не знайдено."
    items: list[dict] = []
    for raw in texts:
        items.extend(parse_qr_payload(raw))
    if not items:
        return [], "Знайдений QR-код не містить 2FA ключа."
    return items, None
