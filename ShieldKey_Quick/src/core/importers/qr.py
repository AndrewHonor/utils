"""QR code scanning, Google Authenticator migration decoding, and QR generation."""

from __future__ import annotations

import base64
import hashlib
import io
import urllib.parse

import pyotp

from core.logger import get_logger
from core.otp import (
    is_valid_secret,
    normalize_algorithm,
    normalize_digits,
    normalize_period,
    normalize_secret,
)

log = get_logger("importers.qr")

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


def decode_qrs_from_pil(image) -> list[str]:
    import zxingcpp
    rgb = image.convert("RGB")
    results = zxingcpp.read_barcodes(rgb, formats=zxingcpp.BarcodeFormat.QRCode)
    return [r.text for r in results if r.valid and r.text]


def decode_qr_from_pil(image) -> str | None:
    texts = decode_qrs_from_pil(image)
    return texts[0] if texts else None


def decode_qr_from_file(path: str) -> list[dict]:
    from PIL import Image
    with Image.open(path) as img:
        texts = decode_qrs_from_pil(img)
    items: list[dict] = []
    for raw in texts:
        items.extend(parse_qr_payload(raw))
    return items


def decode_qr_from_clipboard() -> tuple[list[dict], str | None]:
    from PIL import Image, ImageGrab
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


def build_otpauth_uri(account: dict) -> str:
    name = str(account.get("name") or "2FA").strip() or "2FA"
    desc = str(account.get("desc") or "").strip()
    label = f"{name}:{desc}" if desc else name
    params = {
        "secret": normalize_secret(str(account.get("secret") or "")),
        "issuer": name,
        "algorithm": normalize_algorithm(account.get("algorithm", "SHA1")),
        "digits": str(normalize_digits(account.get("digits", 6))),
        "period": str(normalize_period(account.get("period", 30))),
    }
    return f"otpauth://totp/{urllib.parse.quote(label, safe=':')}?{urllib.parse.urlencode(params)}"


def generate_qr_png_bytes(uri: str, size: int = 240) -> bytes:
    import zxingcpp
    from PIL import Image
    barcode = zxingcpp.create_barcode(uri, zxingcpp.BarcodeFormat.QRCode)
    img_raw = zxingcpp.write_barcode_to_image(barcode, scale=6)
    h, w = img_raw.shape[:2]
    pil_img = Image.frombytes("L", (w, h), bytes(img_raw)).resize((size, size), Image.NEAREST)
    buf = io.BytesIO()
    pil_img.save(buf, format="PNG")
    return buf.getvalue()


def decode_qr_from_screen() -> tuple[list[dict], str | None]:
    from PIL import ImageGrab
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
