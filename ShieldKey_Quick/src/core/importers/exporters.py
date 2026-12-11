"""Exporters to standard 2FA formats (.2fas JSON and plain otpauth:// URI list)."""

from __future__ import annotations

import json

from core.importers.qr import build_otpauth_uri
from core.otp import normalize_algorithm, normalize_digits, normalize_period, normalize_secret


def export_2fas_file(path: str, accounts: list[dict]) -> None:
    """Export accounts to standard 2FAS (.2fas) JSON format."""
    groups_seen: dict[str, str] = {}
    groups_list: list[dict] = []
    services: list[dict] = []
    for idx, acc in enumerate(accounts):
        grp_name = str(acc.get("group") or "Загальне").strip() or "Загальне"
        if grp_name not in groups_seen:
            gid = f"grp-{len(groups_seen) + 1}"
            groups_seen[grp_name] = gid
            groups_list.append({"id": gid, "name": grp_name, "isExpanded": True})
        name = str(acc.get("name") or "2FA")
        desc = str(acc.get("desc") or "").strip()
        services.append(
            {
                "name": name,
                "secret": normalize_secret(str(acc.get("secret") or "")),
                "groupId": groups_seen[grp_name],
                "order": {"position": idx},
                "otp": {
                    "label": f"{name}:{desc}" if desc else name,
                    "account": desc,
                    "issuer": name,
                    "digits": normalize_digits(acc.get("digits", 6)),
                    "period": normalize_period(acc.get("period", 30)),
                    "algorithm": normalize_algorithm(acc.get("algorithm", "SHA1")),
                    "tokenType": "TOTP",
                    "source": "Link",
                },
            }
        )
    payload = {"services": services, "groups": groups_list, "schemaVersion": 4}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)


def export_otpauth_txt(path: str, accounts: list[dict]) -> None:
    """Export accounts as plain otpauth://totp/... lines (compatible with Ente Auth & others)."""
    lines = [build_otpauth_uri(acc) for acc in accounts]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))
