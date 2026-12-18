"""Content recognition and key matching for uploaded and transferred files."""
import base64
import hmac
from dataclasses import dataclass, field
from pathlib import Path

import httpx

import pansh_crypt as crypto
from pansh_keys import MASTER, Key, KeyState


@dataclass(frozen=True)
class CipherMatch:
    header: crypto.FileHeader
    key: Key = field(repr=False)
    owns_header: bool = False

    @property
    def master_key(self) -> crypto.EncryptionKey | None:
        return self.key.encryption_key if self.owns_header else None


def match_saved_keys(data: bytes, size: int, state: KeyState) -> CipherMatch | None:
    """Return authenticated metadata, or leave the stored bytes visible as-is."""
    if not crypto.is_ciphertext(data, size):
        return None
    raw_key = data[9] == 0
    for key in state.keys:
        if raw_key != (key.kind == MASTER):
            continue
        try:
            header = crypto.parse_header(data, key.encryption_key)
        except crypto.WrongPassword:
            continue
        except crypto.CryptError:
            break
        if crypto.cipher_size(header) == size:
            return CipherMatch(header, key, owns_header=True)

    if not crypto.has_share_slot(data):
        return None
    for key in state.keys:
        try:
            params = crypto.parse_share_slot(data, key.export_text())
        except crypto.WrongPassword:
            continue
        except crypto.CryptError:
            break
        params.pop("name")
        header = crypto.FileHeader(crypto.VERSION, **params, has_share=True)
        if crypto.cipher_size(header) == size:
            return CipherMatch(header, key)
    return None


def encrypt_unless_ciphertext(src: Path, dst: Path, master_key: crypto.EncryptionKey, *, share_password: str = "",
                              share_name: str = "") -> crypto.FileHeader | None:
    """Write an encrypted file to dst, unless src already has the PanshFS format."""
    src = Path(src)
    with src.open("rb") as handle:
        if crypto.is_ciphertext(handle.read(crypto.HEADER_SIZE), src.stat().st_size):
            return None
    return crypto.encrypt_file(src, dst, master_key, share_password=share_password, share_name=share_name)


def file_share_password(key: crypto.EncryptionKey, docid: str) -> str:
    material = key.encode("utf-8") if isinstance(key, str) else key
    secret = hmac.digest(material, b"PanshFS file sharing v1\0" + docid.encode("utf-8"), "sha256")[:24]
    return base64.urlsafe_b64encode(secret).decode("ascii")


def matching_share_password(data: bytes, passwords) -> str | None:
    if not crypto.has_share_slot(data):
        return None
    for password in passwords:
        try:
            crypto.parse_share_slot(data, password)
        except crypto.WrongPassword:
            continue
        except crypto.CryptError:
            return None
        return password
    return None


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
