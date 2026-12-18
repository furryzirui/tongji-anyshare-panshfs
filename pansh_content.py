"""Content recognition and key matching for uploaded and transferred files."""
import base64
import hmac
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import httpx

import pansh_crypt as crypto
from pansh_keys import MASTER, SHARE_PASSWORD, KeyState


@dataclass(frozen=True)
class CipherMatch:
    header: crypto.FileHeader
    master_key: bytes | None = field(repr=False, default=None)
    shared_name: str = ""


def match_header(data: bytes, size: int, masters: Iterable[bytes],
                 share_passwords: Iterable[str] = ()) -> CipherMatch | None:
    """Return authenticated metadata, or leave the stored bytes visible as-is."""
    if not crypto.is_ciphertext(data, size):
        return None
    for master in masters:
        try:
            header = crypto.parse_header(data, master)
        except crypto.WrongPassword:
            continue
        except crypto.CryptError:
            break
        if crypto.cipher_size(header) == size:
            return CipherMatch(header, master)

    salt, _, _, ciphertext = crypto._parse_share_fields(data)
    if not any(salt) or not any(ciphertext):
        return None
    for password in share_passwords:
        try:
            params = crypto.parse_share_slot(data, password)
        except crypto.WrongPassword:
            continue
        except crypto.CryptError:
            break
        name = params.pop("name")
        header = crypto.FileHeader(crypto.VERSION, **params, has_share=True)
        if crypto.cipher_size(header) == size:
            return CipherMatch(header, shared_name=name)
    return None


def encrypt_unless_ciphertext(src: Path, dst: Path, master_key: bytes, *, share_password: str = "",
                              share_name: str = "") -> bool:
    """Write an encrypted file to dst, unless src already has the PanshFS format."""
    src = Path(src)
    with src.open("rb") as handle:
        if crypto.is_ciphertext(handle.read(crypto.HEADER_SIZE), src.stat().st_size):
            return False
    crypto.encrypt_file(src, dst, master_key, share_password=share_password, share_name=share_name)
    return True


def file_share_password(key: bytes, docid: str) -> str:
    secret = hmac.digest(key, b"PanshFS file sharing v1\0" + docid.encode("utf-8"), "sha256")[:24]
    return base64.urlsafe_b64encode(secret).decode("ascii")


def saved_share_passwords(state: KeyState) -> tuple[str, ...]:
    return tuple(key.secret.decode("utf-8") for key in state.keys if key.kind == SHARE_PASSWORD)


def match_saved_keys(data: bytes, size: int, state: KeyState) -> CipherMatch | None:
    masters = tuple(key.secret for key in state.keys if key.kind == MASTER)
    return match_header(data, size, masters, saved_share_passwords(state))


def read_remote_range(client: httpx.Client, url: str, offset: int, length: int,
                      *, timeout: float = 120) -> bytes:
    """Bound memory and network consumption when a server ignores Range."""
    if length <= 0:
        return b""
    headers = {"Range": f"bytes={offset}-{offset + length - 1}", "Accept-Encoding": "identity"}
    with client.stream("GET", url, headers=headers, timeout=timeout) as resp:
        resp.raise_for_status()
        skip = offset if resp.status_code == 200 else 0
        result = bytearray()
        for chunk in resp.iter_bytes():
            if skip >= len(chunk):
                skip -= len(chunk)
                continue
            result.extend(chunk[skip:skip + length - len(result)])
            skip = 0
            if len(result) == length:
                break
    return bytes(result)
