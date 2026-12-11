"""Named Pipe client for the ShieldKeyVaultService (App-Bound Encryption)."""

from __future__ import annotations

import base64
import json
import os
import struct

SERVICE_NAME = "ShieldKeyVaultService"
PIPE_NAME = r"\\.\pipe\ShieldKey_Quick_Vault"
PROGRAM_DATA_DIR = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ShieldKey_Quick")
VAULT_KEY_FILE = os.path.join(PROGRAM_DATA_DIR, "vault.key")
VAULT_AAD = b"ShieldKey_Quick::AppBound::v1"
MAX_MSG_BYTES = 4 * 1024 * 1024  # 4 MB


def _pipe_request(payload: dict) -> dict:
    raw = json.dumps(payload).encode("utf-8")
    with open(PIPE_NAME, "r+b", buffering=0) as f:
        f.write(struct.pack("<I", len(raw)) + raw)
        hdr = f.read(4)
        if len(hdr) < 4:
            raise OSError("Vault service returned empty response")
        (length,) = struct.unpack("<I", hdr)
        body = f.read(length)
        return json.loads(body.decode("utf-8"))


def is_vault_service_available() -> bool:
    try:
        resp = _pipe_request({"op": "ping"})
        return bool(resp.get("ok"))
    except OSError:
        return False


def vault_encrypt(data: bytes) -> bytes:
    resp = _pipe_request({"op": "encrypt", "data": base64.b64encode(data).decode("ascii")})
    if not resp.get("ok"):
        raise PermissionError(f"Vault service denied encrypt: {resp.get('error')}")
    return base64.b64decode(resp["data"])


def vault_decrypt(blob: bytes) -> bytes:
    resp = _pipe_request({"op": "decrypt", "data": base64.b64encode(blob).decode("ascii")})
    if not resp.get("ok"):
        raise PermissionError(f"Vault service denied decrypt: {resp.get('error')}")
    return base64.b64decode(resp["data"])
