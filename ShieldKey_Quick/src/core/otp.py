import hashlib
import time
import pyotp

SUPPORTED_ALGORITHMS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}

_time_offset_seconds: float = 0.0


def set_time_offset(offset: float) -> None:
    global _time_offset_seconds
    _time_offset_seconds = float(offset)


def get_time_offset() -> float:
    return _time_offset_seconds


def normalize_secret(secret: str) -> str:
    return "".join(str(secret or "").split()).upper()


def normalize_algorithm(algorithm: str | None) -> str:
    alg = str(algorithm or "SHA1").strip().upper().replace("-", "")
    return alg if alg in SUPPORTED_ALGORITHMS else "SHA1"


def normalize_digits(digits: int | str | None) -> int:
    try:
        d = int(digits or 6)
    except (TypeError, ValueError):
        return 6
    return d if d in (6, 7, 8) else 6


def normalize_period(period: int | str | None) -> int:
    try:
        p = int(period or 30)
    except (TypeError, ValueError):
        return 30
    return p if 10 <= p <= 300 else 30


def is_valid_secret(secret: str) -> bool:
    s = normalize_secret(secret)
    if not s:
        return False
    try:
        pyotp.TOTP(s).now()
        return True
    except Exception:
        return False


def generate_totp(
    secret: str,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
) -> str:
    try:
        alg = normalize_algorithm(algorithm)
        totp = pyotp.TOTP(
            normalize_secret(secret),
            digits=normalize_digits(digits),
            digest=SUPPORTED_ALGORITHMS[alg],
            interval=normalize_period(period),
        )
        if _time_offset_seconds:
            return totp.at(int(time.time() + _time_offset_seconds))
        return totp.now()
    except Exception:
        return "ERR"


def generate_totp_for_account(account: dict) -> str:
    return generate_totp(
        account.get("secret", ""),
        digits=normalize_digits(account.get("digits", 6)),
        period=normalize_period(account.get("period", 30)),
        algorithm=normalize_algorithm(account.get("algorithm", "SHA1")),
    )


def format_code(code: str) -> str:
    if not code or not code.isdigit():
        return code
    if len(code) == 6:
        return f"{code[:3]} {code[3:]}"
    if len(code) == 8:
        return f"{code[:4]} {code[4:]}"
    return code


def remaining_ms(period: int = 30) -> int:
    p = normalize_period(period)
    period_ms = p * 1000
    now_ms = int((time.time() + _time_offset_seconds) * 1000)
    return period_ms - (now_ms % period_ms)
