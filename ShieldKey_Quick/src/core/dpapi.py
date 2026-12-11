"""Windows DPAPI encryption/decryption with application-specific entropy."""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import hashlib
import os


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
