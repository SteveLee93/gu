"""Encrypted local credential store for Gersang accounts using Windows DPAPI.

Passwords are NEVER written in plaintext. On Windows, encryption uses
`CryptProtectData` / `CryptUnprotectData` bound to the current Windows user
account (`CRYPTPROTECT_UI_FORBIDDEN = 0x1`).
"""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import json
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)

DEFAULT_ACCOUNTS_PATH = Path(__file__).resolve().parent.parent / "data" / "accounts.json"

_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_DPAPI_ENTROPY = b"GersangPacketUtility::AccountVault::v1"


class CredentialError(RuntimeError):
    """Raised when DPAPI encryption/decryption or vault I/O fails."""


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _make_blob(raw: bytes) -> tuple[_DATA_BLOB, ctypes.Array[ctypes.c_char]]:
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf


def dpapi_encrypt(plaintext: str) -> str:
    """Encrypt UTF-8 text with Windows DPAPI and return a Base64 string."""
    if not plaintext:
        return ""
    if sys.platform != "win32":
        raise CredentialError("Windows DPAPI is only available on Windows.")

    raw = plaintext.encode("utf-8")
    in_blob, _in_buf = _make_blob(raw)
    entropy_blob, _ent_buf = _make_blob(_DPAPI_ENTROPY)
    out_blob = _DATA_BLOB()

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "GersangPacketUtility",
        ctypes.byref(entropy_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise CredentialError(f"CryptProtectData failed (GetLastError={ctypes.GetLastError()})")

    try:
        encrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)

    return base64.b64encode(encrypted).decode("ascii")


def dpapi_decrypt(cipher_b64: str) -> str:
    """Decrypt a Base64 DPAPI blob back into UTF-8 plaintext."""
    if not cipher_b64:
        return ""
    if sys.platform != "win32":
        raise CredentialError("Windows DPAPI is only available on Windows.")

    try:
        raw = base64.b64decode(cipher_b64.encode("ascii"))
    except Exception as exc:
        raise CredentialError(f"Invalid Base64 credential payload: {exc}") from exc

    in_blob, _in_buf = _make_blob(raw)
    entropy_blob, _ent_buf = _make_blob(_DPAPI_ENTROPY)
    out_blob = _DATA_BLOB()

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(entropy_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise CredentialError(f"CryptUnprotectData failed (GetLastError={ctypes.GetLastError()})")

    try:
        decrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)

    return decrypted.decode("utf-8")


@dataclass(slots=True)
class AccountEntry:
    account_id: str
    nickname: str = ""
    preferred_server: str = "main"
    has_password: bool = False

    def display_label(self) -> str:
        if self.nickname and self.nickname != self.account_id:
            return f"{self.nickname} ({self.account_id})"
        return self.account_id


class AccountStore:
    """JSON-backed account vault with encrypted passwords."""

    def __init__(
        self,
        path: str | Path = DEFAULT_ACCOUNTS_PATH,
        *,
        encrypt_fn: Callable[[str], str] = dpapi_encrypt,
        decrypt_fn: Callable[[str], str] = dpapi_decrypt,
    ) -> None:
        self._path = Path(path)
        self._encrypt = encrypt_fn
        self._decrypt = decrypt_fn
        self._records: list[dict[str, Any]] = []
        self.load()

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> None:
        self._records = []
        if not self._path.exists():
            return
        try:
            with self._path.open("r", encoding="utf-8") as fp:
                payload = json.load(fp)
            if isinstance(payload, dict) and isinstance(payload.get("accounts"), list):
                for item in payload["accounts"]:
                    if not isinstance(item, dict):
                        continue
                    aid = str(item.get("account_id") or "").strip()
                    if not aid:
                        continue
                    srv = str(item.get("preferred_server") or "main").lower()
                    if srv not in ("main", "test", "inak"):
                        srv = "main"
                    self._records.append(
                        {
                            "account_id": aid,
                            "nickname": str(item.get("nickname") or "").strip(),
                            "preferred_server": srv,
                            "password_dpapi": str(item.get("password_dpapi") or ""),
                        }
                    )
        except Exception as exc:
            logger.warning("Failed to load account vault %s: %s", self._path, exc)

    def save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"version": 1, "accounts": self._records}
        with self._path.open("w", encoding="utf-8") as fp:
            json.dump(payload, fp, ensure_ascii=False, indent=2)

    def list_accounts(self) -> list[AccountEntry]:
        return [
            AccountEntry(
                account_id=r["account_id"],
                nickname=r["nickname"],
                preferred_server=r["preferred_server"],
                has_password=bool(r.get("password_dpapi")),
            )
            for r in self._records
        ]

    def get_account(self, account_id: str) -> AccountEntry | None:
        key = account_id.strip()
        for r in self._records:
            if r["account_id"] == key:
                return AccountEntry(
                    account_id=r["account_id"],
                    nickname=r["nickname"],
                    preferred_server=r["preferred_server"],
                    has_password=bool(r.get("password_dpapi")),
                )
        return None

    def upsert_account(
        self,
        account_id: str,
        password: str | None = None,
        *,
        nickname: str = "",
        preferred_server: str = "main",
    ) -> AccountEntry:
        """Create or update an account.

        If `password` is None when updating an existing account, the existing
        encrypted password is preserved.
        """
        aid = account_id.strip()
        if not aid:
            raise ValueError("계정 아이디를 입력해 주세요.")
        srv = preferred_server.lower() if preferred_server.lower() in ("main", "test", "inak") else "main"
        nick = nickname.strip()

        existing: dict[str, Any] | None = None
        for r in self._records:
            if r["account_id"] == aid:
                existing = r
                break

        if existing is not None:
            existing["nickname"] = nick
            existing["preferred_server"] = srv
            if password is not None:
                existing["password_dpapi"] = self._encrypt(password) if password else ""
            rec = existing
        else:
            enc = self._encrypt(password) if password else ""
            rec = {
                "account_id": aid,
                "nickname": nick,
                "preferred_server": srv,
                "password_dpapi": enc,
            }
            self._records.append(rec)

        self.save()
        return AccountEntry(
            account_id=rec["account_id"],
            nickname=rec["nickname"],
            preferred_server=rec["preferred_server"],
            has_password=bool(rec.get("password_dpapi")),
        )

    def remove_account(self, account_id: str) -> bool:
        key = account_id.strip()
        before = len(self._records)
        self._records = [r for r in self._records if r["account_id"] != key]
        if len(self._records) != before:
            self.save()
            return True
        return False

    def get_password(self, account_id: str) -> str:
        key = account_id.strip()
        for r in self._records:
            if r["account_id"] == key:
                enc = r.get("password_dpapi") or ""
                if not enc:
                    return ""
                return self._decrypt(enc)
        return ""
