"""Client-side envelope encryption for PanshFS vaults (P:\\Vault).

File format (version 1):
    Header (106 bytes):
        8   magic  b"PFSENC01"
        1   version = 1
        1   flags = 0
        4   chunk_size (big-endian uint32, default 65536)
        16  file_id
        12  header_nonce
        48  AES-256-GCM(header_key, nonce=header_nonce, aad=prefix) plaintext:
                content_key(32) || plaintext_size(>Q) || total_chunks(>Q)
        16  GCM tag
    Body: total_chunks records, each:
        12  chunk nonce
        <= chunk_size ciphertext
        16  GCM tag
        AAD = header_nonce || >Q chunk_index || >Q total_chunks

Empty files are stored as 0 bytes. Non-empty plaintext size can be derived
from ciphertext size without reading the header.
"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import secrets
import struct
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"PFSENC02"
VERSION = 2
CHUNK_SIZE = 65536
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_OVERHEAD = NONCE_SIZE + TAG_SIZE  # 28
HEADER_PREFIX_SIZE = 8 + 1 + 1 + 4 + 16 + 12  # 42
HEADER_PAYLOAD_SIZE = 32 + 8 + 8  # 48
HEADER_BASE_SIZE = HEADER_PREFIX_SIZE + HEADER_PAYLOAD_SIZE + TAG_SIZE  # 106
SHARE_NAME_MAX = 128
SHARE_SLOT_SIZE = 16 + 12 + 12 + (32 + 8 + 8 + SHARE_NAME_MAX) + TAG_SIZE  # 232
HEADER_SIZE = HEADER_BASE_SIZE + SHARE_SLOT_SIZE  # 338
SHARE_MANIFEST = ".panshfs-share.json"
SHARE_MANIFEST_AAD = b"panshfs-share-v1"
NAME_SUFFIX = ".pfs"
NAME_PAD_BLOCK = 32
MAX_NAME_LEN = 250
VAULT_FILE = ".panshfs-vault.json"
VAULT_DIR_NAME = "Vault"
VAULT_AAD = b"panshfs-vault-v1"
HKDF_HEADER_INFO = b"panshfs-v1 header"
HKDF_NAME_INFO = b"panshfs-v1 name"

DEFAULT_KDF = {"name": "argon2id", "time_cost": 3, "memory_cost": 65536, "parallelism": 1}


class CryptError(RuntimeError):
    pass


class WrongPassword(CryptError):
    pass


class CorruptData(CryptError):
    pass


@dataclass(frozen=True)
class FileHeader:
    version: int
    chunk_size: int
    file_id: bytes
    header_nonce: bytes
    content_key: bytes
    plaintext_size: int
    total_chunks: int
    header_size: int = HEADER_SIZE
    has_share: bool = False
    share_salt: bytes = b""
    share_kdf: dict | None = None
    share_nonce: bytes = b""
    share_ct: bytes = b""


# ---------- key derivation ----------

def derive_header_key(mk: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=HKDF_HEADER_INFO).derive(mk)


def derive_name_key(mk: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=64, salt=None,
                info=HKDF_NAME_INFO).derive(mk)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def kdf_derive(password: str | bytes, salt: bytes, params: dict | None = None) -> bytes:
    params = {**DEFAULT_KDF, **(params or {})}
    secret = password.encode("utf-8") if isinstance(password, str) else password
    if secret == b"":
        raise CryptError("密码不能为空")
    name = (params.get("name") or "argon2id").lower()
    if name == "argon2id":
        return hash_secret_raw(
            secret,
            salt,
            time_cost=int(params.get("time_cost", 3)),
            memory_cost=int(params.get("memory_cost", 65536)),
            parallelism=int(params.get("parallelism", 1)),
            hash_len=32,
            type=Argon2Type.ID,
        )
    if name == "scrypt":
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        return Scrypt(salt=salt, length=32,
                      n=int(params.get("n", 1 << 15)),
                      r=int(params.get("r", 8)),
                      p=int(params.get("p", 1))).derive(secret)
    raise CryptError(f"不支持的 KDF：{name}")


def _wrap_key(kek: bytes, mk: bytes, aad: bytes = VAULT_AAD) -> bytes:
    nonce = secrets.token_bytes(NONCE_SIZE)
    return nonce + AESGCM(kek).encrypt(nonce, mk, aad)


def _unwrap_key(kek: bytes, blob: bytes, aad: bytes = VAULT_AAD) -> bytes:
    if len(blob) < NONCE_SIZE + 16:
        raise CorruptData("密钥包裹数据损坏")
    nonce, ct = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    try:
        return AESGCM(kek).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise WrongPassword("密码不正确") from exc


# ---------- file header / chunks ----------

def _header_prefix(chunk_size: int, file_id: bytes, header_nonce: bytes,
                   version: int = VERSION, flags: int = 0) -> bytes:
    return MAGIC + bytes([version, flags]) + struct.pack(">I", chunk_size) + file_id + header_nonce


def build_header(mk: bytes, content_key: bytes, plaintext_size: int, total_chunks: int,
                 chunk_size: int = CHUNK_SIZE, *, file_id: bytes | None = None,
                 header_nonce: bytes | None = None, share_slot: bytes | None = None) -> bytes:
    file_id = file_id or secrets.token_bytes(16)
    header_nonce = header_nonce or secrets.token_bytes(NONCE_SIZE)
    prefix = _header_prefix(chunk_size, file_id, header_nonce)
    payload = content_key + struct.pack(">QQ", plaintext_size, total_chunks)
    ct = AESGCM(derive_header_key(mk)).encrypt(header_nonce, payload, prefix)
    slot = share_slot if share_slot is not None else bytes(SHARE_SLOT_SIZE)
    if len(slot) != SHARE_SLOT_SIZE:
        raise CryptError("分享槽长度不正确")
    return prefix + ct + slot


def _parse_share_fields(header: bytes) -> tuple[bytes, dict, bytes, bytes]:
    slot = header[HEADER_BASE_SIZE:HEADER_SIZE]
    if len(slot) != SHARE_SLOT_SIZE:
        raise CorruptData("分享槽不完整")
    salt = slot[0:16]
    time_cost, memory_cost, parallelism = struct.unpack(">III", slot[16:28])
    nonce = slot[28:40]
    ct = slot[40:SHARE_SLOT_SIZE]
    kdf = {"name": "argon2id", "time_cost": time_cost,
           "memory_cost": memory_cost, "parallelism": parallelism}
    return salt, kdf, nonce, ct


def parse_header(header: bytes, mk: bytes) -> FileHeader:
    if len(header) < HEADER_SIZE:
        raise CorruptData("文件头不完整")
    if header[:8] != MAGIC:
        raise CorruptData("不是 PanshFS 加密文件")
    version = header[8]
    if version != VERSION:
        raise CryptError(f"不支持的加密版本：{version}")
    chunk_size = struct.unpack(">I", header[10:14])[0]
    if not (4096 <= chunk_size <= 4 * 1024 * 1024):
        raise CorruptData("加密块大小异常")
    file_id = header[14:30]
    header_nonce = header[30:42]
    body = header[42:HEADER_BASE_SIZE]
    try:
        payload = AESGCM(derive_header_key(mk)).decrypt(header_nonce, body, header[:42])
    except InvalidTag as exc:
        raise WrongPassword("文件头认证失败（密钥不匹配或文件被篡改）") from exc
    if len(payload) != HEADER_PAYLOAD_SIZE:
        raise CorruptData("文件头负载长度异常")
    content_key = payload[:32]
    plaintext_size, total_chunks = struct.unpack(">QQ", payload[32:48])
    if plaintext_size <= 0 or total_chunks <= 0:
        raise CorruptData("文件头中的大小无效")
    expected = (plaintext_size + chunk_size - 1) // chunk_size
    if total_chunks != expected:
        raise CorruptData("文件头块数不一致")
    salt, kdf, snonce, sct = _parse_share_fields(header)
    has_share = any(salt) and any(sct)
    return FileHeader(version, chunk_size, file_id, header_nonce,
                      content_key, plaintext_size, total_chunks,
                      header_size=HEADER_SIZE, has_share=has_share,
                      share_salt=salt, share_kdf=kdf if has_share else None,
                      share_nonce=snonce, share_ct=sct)


def parse_base_prefix(header: bytes) -> tuple[int, bytes, bytes]:
    """Read chunk_size/file_id/header_nonce without any key."""
    if len(header) < HEADER_SIZE:
        raise CorruptData("文件头不完整")
    if header[:8] != MAGIC:
        raise CorruptData("不是 PanshFS 加密文件")
    if header[8] != VERSION:
        raise CryptError(f"不支持的加密版本：{header[8]}")
    chunk_size = struct.unpack(">I", header[10:14])[0]
    if not (4096 <= chunk_size <= 4 * 1024 * 1024):
        raise CorruptData("加密块大小异常")
    return chunk_size, header[14:30], header[30:42]


def plaintext_size_from_cipher(csize: int) -> int:
    """Plaintext size for a non-empty ciphertext; 0 stays 0."""
    if csize == 0:
        return 0
    if csize < HEADER_SIZE + CHUNK_OVERHEAD + 1:
        raise CorruptData("密文长度无效")
    body = csize - HEADER_SIZE
    full, rem = divmod(body, CHUNK_SIZE + CHUNK_OVERHEAD)
    if rem == 0:
        return full * CHUNK_SIZE
    if rem < CHUNK_OVERHEAD + 1:
        raise CorruptData("密文长度不是有效块结构")
    return full * CHUNK_SIZE + (rem - CHUNK_OVERHEAD)


def chunk_record_size(header: FileHeader, index: int) -> int:
    if index < header.total_chunks - 1:
        return header.chunk_size + CHUNK_OVERHEAD
    last_plain = header.plaintext_size - (header.total_chunks - 1) * header.chunk_size
    return last_plain + CHUNK_OVERHEAD


def chunk_cipher_offset(header: FileHeader, index: int) -> int:
    return HEADER_SIZE + index * (header.chunk_size + CHUNK_OVERHEAD)


def chunk_aad(header: FileHeader, index: int) -> bytes:
    return header.header_nonce + struct.pack(">QQ", index, header.total_chunks)


def encrypt_chunk(content_key: bytes, header_nonce: bytes, index: int, total_chunks: int,
                  plaintext: bytes) -> bytes:
    nonce = secrets.token_bytes(NONCE_SIZE)
    aad = header_nonce + struct.pack(">QQ", index, total_chunks)
    return nonce + AESGCM(content_key).encrypt(nonce, plaintext, aad)


def decrypt_chunk(content_key: bytes, header_nonce: bytes, index: int, total_chunks: int,
                  record: bytes) -> bytes:
    if len(record) < NONCE_SIZE + TAG_SIZE:
        raise CorruptData("密文块过短")
    nonce, ct = record[:NONCE_SIZE], record[NONCE_SIZE:]
    aad = header_nonce + struct.pack(">QQ", index, total_chunks)
    try:
        return AESGCM(content_key).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise CorruptData(f"密文块 {index} 认证失败") from exc


def plaintext_range_for_chunks(header: FileHeader, offset: int, length: int) -> tuple[int, int, int, int]:
    """Return (first_chunk, last_chunk, cipher_start, cipher_end) for a plaintext range."""
    if offset < 0 or length < 0:
        raise CryptError("无效的读取范围")
    if length == 0:
        return 0, -1, HEADER_SIZE, HEADER_SIZE
    if offset >= header.plaintext_size:
        return 0, -1, HEADER_SIZE, HEADER_SIZE
    end = min(offset + length, header.plaintext_size)
    first = offset // header.chunk_size
    last = (end - 1) // header.chunk_size
    cstart = chunk_cipher_offset(header, first)
    cend = chunk_cipher_offset(header, last) + chunk_record_size(header, last)
    return first, last, cstart, cend


def decrypt_chunks_slice(header: FileHeader, cipher_blob: bytes, first: int, last: int,
                         offset: int, length: int) -> bytes:
    if last < first:
        return b""
    pos = 0
    parts: list[bytes] = []
    for idx in range(first, last + 1):
        size = chunk_record_size(header, idx)
        record = cipher_blob[pos:pos + size]
        if len(record) != size:
            raise CorruptData(f"密文块 {idx} 长度不足")
        pos += size
        parts.append(decrypt_chunk(header.content_key, header.header_nonce,
                                   idx, header.total_chunks, record))
    data = b"".join(parts)
    start_in = offset - first * header.chunk_size
    end_in = start_in + min(length, header.plaintext_size - offset)
    return data[start_in:end_in]


def encrypt_file(src: str | Path, dst: str | Path, mk: bytes,
                 chunk_size: int = CHUNK_SIZE) -> tuple[int, int]:
    """Encrypt src -> dst with a fresh file key. Returns (plaintext_size, ciphertext_size)."""
    src = Path(src)
    dst = Path(dst)
    size = src.stat().st_size
    if size == 0:
        dst.write_bytes(b"")
        return 0, 0
    total_chunks = (size + chunk_size - 1) // chunk_size
    content_key = secrets.token_bytes(32)
    file_id = secrets.token_bytes(16)
    header_nonce = secrets.token_bytes(NONCE_SIZE)
    header = build_header(mk, content_key, size, total_chunks, chunk_size,
                          file_id=file_id, header_nonce=header_nonce)
    written = 0
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        fout.write(header)
        written += len(header)
        for index in range(total_chunks):
            plain = fin.read(chunk_size)
            if not plain:
                break
            record = encrypt_chunk(content_key, header_nonce, index, total_chunks, plain)
            fout.write(record)
            written += len(record)
        fout.flush()
        os.fsync(fout.fileno())
    return size, written


def decrypt_file(src: str | Path, dst: str | Path, mk: bytes) -> int:
    """Decrypt a full ciphertext file. Returns plaintext size."""
    src = Path(src)
    dst = Path(dst)
    csize = src.stat().st_size
    if csize == 0:
        dst.write_bytes(b"")
        return 0
    with open(src, "rb") as fin:
        header_bytes = fin.read(HEADER_SIZE)
        header = parse_header(header_bytes, mk)
        total = 0
        with open(dst, "wb") as fout:
            for index in range(header.total_chunks):
                record = fin.read(chunk_record_size(header, index))
                if len(record) != chunk_record_size(header, index):
                    raise CorruptData("密文被截断")
                plain = decrypt_chunk(header.content_key, header.header_nonce,
                                      index, header.total_chunks, record)
                fout.write(plain)
                total += len(plain)
        if total != header.plaintext_size:
            raise CorruptData("解密后大小与文件头不一致")
    return total


def encrypt_bytes(data: bytes, mk: bytes) -> bytes:
    """Small in-memory helper (tests / manifests)."""
    if not data:
        return b""
    import io
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "plain"
        dst = Path(td) / "cipher"
        src.write_bytes(data)
        encrypt_file(src, dst, mk)
        return dst.read_bytes()


def decrypt_bytes(data: bytes, mk: bytes) -> bytes:
    if not data:
        return b""
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "cipher"
        dst = Path(td) / "plain"
        src.write_bytes(data)
        decrypt_file(src, dst, mk)
        return dst.read_bytes()


# ---------- encrypted share: header share slot + folder manifest ----------

def build_share_slot(base_prefix: bytes, content_key: bytes, plaintext_size: int,
                     total_chunks: int, plaintext_name: str, share_password: str,
                     *, kdf: dict | None = None) -> bytes:
    """Build the fixed 232-byte share slot for a file header."""
    params = {**DEFAULT_KDF, **(kdf or {})}
    salt = secrets.token_bytes(16)
    share_key = kdf_derive(share_password, salt, params)
    name_bytes = unicodedata.normalize("NFC", plaintext_name).encode("utf-8")
    if len(name_bytes) > SHARE_NAME_MAX:
        name_bytes = name_bytes[:SHARE_NAME_MAX]
    name_pad = name_bytes + bytes(SHARE_NAME_MAX - len(name_bytes))
    payload = content_key + struct.pack(">QQ", plaintext_size, total_chunks) + name_pad
    share_nonce = secrets.token_bytes(NONCE_SIZE)
    ct = AESGCM(share_key).encrypt(share_nonce, payload, base_prefix)
    slot = (salt
            + struct.pack(">III", int(params["time_cost"]), int(params["memory_cost"]),
                          int(params["parallelism"]))
            + share_nonce + ct)
    if len(slot) != SHARE_SLOT_SIZE:
        raise CryptError("分享槽长度异常")
    return slot


def patch_share_slot(src: str | Path, dst: str | Path, mk: bytes,
                     share_password: str, plaintext_name: str, *,
                     kdf: dict | None = None) -> None:
    """Copy ciphertext src -> dst with the header share slot filled in."""
    src = Path(src)
    dst = Path(dst)
    with open(src, "rb") as fin:
        header_bytes = fin.read(HEADER_SIZE)
        header = parse_header(header_bytes, mk)
        slot = build_share_slot(header_bytes[:HEADER_PREFIX_SIZE],
                                header.content_key, header.plaintext_size,
                                header.total_chunks, plaintext_name,
                                share_password, kdf=kdf)
        new_header = header_bytes[:HEADER_BASE_SIZE] + slot
        with open(dst, "wb") as fout:
            fout.write(new_header)
            while True:
                chunk = fin.read(1 << 20)
                if not chunk:
                    break
                fout.write(chunk)
            fout.flush()
            os.fsync(fout.fileno())


def parse_share_slot(header_bytes: bytes, share_password: str) -> dict:
    """Unlock a file's share slot with the independent share password."""
    chunk_size, file_id, header_nonce = parse_base_prefix(header_bytes)
    salt, kdf, nonce, ct = _parse_share_fields(header_bytes)
    if not any(salt) or not any(ct):
        raise CryptError("该文件没有加密分享信息")
    share_key = kdf_derive(share_password, salt, kdf)
    try:
        payload = AESGCM(share_key).decrypt(nonce, ct, header_bytes[:HEADER_PREFIX_SIZE])
    except InvalidTag as exc:
        raise WrongPassword("加密分享密码不正确") from exc
    if len(payload) != 32 + 8 + 8 + SHARE_NAME_MAX:
        raise CorruptData("分享槽负载长度异常")
    content_key = payload[:32]
    plaintext_size, total_chunks = struct.unpack(">QQ", payload[32:48])
    raw_name = payload[48:].rstrip(b"\x00")
    try:
        name = raw_name.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CorruptData("分享文件名无效") from exc
    expected = (plaintext_size + chunk_size - 1) // chunk_size if plaintext_size else 0
    if total_chunks != expected:
        raise CorruptData("分享块数不一致")
    return {
        "chunk_size": chunk_size,
        "file_id": file_id,
        "header_nonce": header_nonce,
        "content_key": content_key,
        "plaintext_size": plaintext_size,
        "total_chunks": total_chunks,
        "name": name,
    }


def decrypt_file_with_params(src: str | Path, dst: str | Path, *, content_key: bytes,
                             header_nonce: bytes, chunk_size: int,
                             plaintext_size: int, total_chunks: int) -> int:
    """Decrypt a PanshFS ciphertext file given chunk parameters (no vault key)."""
    src = Path(src)
    dst = Path(dst)
    csize = src.stat().st_size
    if plaintext_size == 0:
        if csize != 0:
            raise CorruptData("空文件密文长度异常")
        dst.write_bytes(b"")
        return 0
    header = FileHeader(VERSION, chunk_size, b"", header_nonce, content_key,
                        plaintext_size, total_chunks, header_size=HEADER_SIZE)
    total = 0
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        fin.seek(HEADER_SIZE)
        for index in range(total_chunks):
            size = chunk_record_size(header, index)
            record = fin.read(size)
            if len(record) != size:
                raise CorruptData("密文被截断")
            plain = decrypt_chunk(content_key, header_nonce, index, total_chunks, record)
            fout.write(plain)
            total += len(plain)
    if total != plaintext_size:
        raise CorruptData("解密后大小不一致")
    return total


def decrypt_file_with_share(src: str | Path, dst: str | Path,
                            share_password: str) -> tuple[int, str]:
    """Decrypt a single-file encrypted share using the share password."""
    src = Path(src)
    dst = Path(dst)
    csize = src.stat().st_size
    if csize == 0:
        dst.write_bytes(b"")
        return 0, ""
    with open(src, "rb") as fin:
        header_bytes = fin.read(HEADER_SIZE)
    info = parse_share_slot(header_bytes, share_password)
    size = decrypt_file_with_params(
        src, dst,
        content_key=info["content_key"],
        header_nonce=info["header_nonce"],
        chunk_size=info["chunk_size"],
        plaintext_size=info["plaintext_size"],
        total_chunks=info["total_chunks"],
    )
    return size, info["name"]


def encrypt_manifest(manifest: dict, share_password: str, *,
                     kdf: dict | None = None) -> bytes:
    params = {**DEFAULT_KDF, **(kdf or {})}
    salt = secrets.token_bytes(16)
    key = kdf_derive(share_password, salt, params)
    nonce = secrets.token_bytes(NONCE_SIZE)
    raw = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, raw, SHARE_MANIFEST_AAD)
    return json.dumps({
        "version": 1,
        "kdf": params,
        "salt": _b64(salt),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ct),
    }, ensure_ascii=False).encode("utf-8")


def decrypt_manifest(blob: bytes, share_password: str) -> dict:
    try:
        data = json.loads(blob.decode("utf-8"))
    except Exception as exc:
        raise CorruptData("加密分享清单格式无效") from exc
    if int(data.get("version", 0)) != 1:
        raise CryptError("不支持的加密分享清单版本")
    params = data.get("kdf") or DEFAULT_KDF
    try:
        salt = _unb64(data["salt"])
        nonce = _unb64(data["nonce"])
        ct = _unb64(data["ciphertext"])
    except Exception as exc:
        raise CorruptData("加密分享清单损坏") from exc
    key = kdf_derive(share_password, salt, params)
    try:
        raw = AESGCM(key).decrypt(nonce, ct, SHARE_MANIFEST_AAD)
    except InvalidTag as exc:
        raise WrongPassword("加密分享密码不正确") from exc
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise CorruptData("加密分享清单内容无效") from exc


# ---------- filename encryption ----------

def _pad_name(data: bytes) -> bytes:
    pad = NAME_PAD_BLOCK - (len(data) % NAME_PAD_BLOCK)
    if pad == 0:
        pad = NAME_PAD_BLOCK
    return data + bytes([pad]) * pad


def _unpad_name(data: bytes) -> bytes:
    if not data:
        raise CorruptData("文件名为空")
    pad = data[-1]
    if pad < 1 or pad > NAME_PAD_BLOCK or len(data) < pad:
        raise CorruptData("文件名填充无效")
    if data[-pad:] != bytes([pad]) * pad:
        raise CorruptData("文件名填充无效")
    return data[:-pad]


def encrypt_name(name: str, name_key: bytes, aad: bytes = b"") -> str:
    if not name:
        raise CryptError("文件名不能为空")
    raw = unicodedata.normalize("NFC", name).encode("utf-8")
    if len(raw) > 180:
        raise CryptError("文件名过长，无法加密存储")
    siv = AESSIV(name_key).encrypt(_pad_name(raw), [aad] if aad else None)
    encoded = base64.b32encode(siv).decode("ascii").rstrip("=").lower()
    out = encoded + NAME_SUFFIX
    if len(out) > MAX_NAME_LEN:
        raise CryptError("加密后的文件名过长")
    return out


def decrypt_name(cipher_name: str, name_key: bytes, aad: bytes = b"") -> str:
    if not cipher_name.endswith(NAME_SUFFIX):
        raise CorruptData("不是加密文件名")
    body = cipher_name[:-len(NAME_SUFFIX)].upper()
    pad = (-len(body)) % 8
    try:
        siv = base64.b32decode(body + "=" * pad)
    except Exception as exc:
        raise CorruptData("加密文件名编码无效") from exc
    try:
        raw = AESSIV(name_key).decrypt(siv, [aad] if aad else None)
    except InvalidTag as exc:
        raise WrongPassword("文件名解密失败（密钥不匹配或名称被篡改）") from exc
    return _unpad_name(raw).decode("utf-8")


def is_encrypted_name(name: str) -> bool:
    return name.endswith(NAME_SUFFIX)


# ---------- vault config ----------

@dataclass
class VaultConfig:
    version: int
    vault_id: str
    chunk_size: int
    kdf: dict
    salt: bytes
    wrapped_mk: bytes
    recovery_salt: bytes
    recovery_wrapped_mk: bytes
    created_at: str
    name_binding: str = "global"

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "vault_id": self.vault_id,
            "chunk_size": self.chunk_size,
            "kdf": self.kdf,
            "salt": _b64(self.salt),
            "wrapped_mk": _b64(self.wrapped_mk),
            "recovery_salt": _b64(self.recovery_salt),
            "recovery_wrapped_mk": _b64(self.recovery_wrapped_mk),
            "created_at": self.created_at,
            "name_binding": self.name_binding,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "VaultConfig":
        if int(data.get("version", 0)) != 1:
            raise CryptError("不支持的保险库版本")
        return cls(
            version=1,
            vault_id=str(data["vault_id"]),
            chunk_size=int(data.get("chunk_size") or CHUNK_SIZE),
            kdf=dict(data.get("kdf") or DEFAULT_KDF),
            salt=_unb64(data["salt"]),
            wrapped_mk=_unb64(data["wrapped_mk"]),
            recovery_salt=_unb64(data["recovery_salt"]),
            recovery_wrapped_mk=_unb64(data["recovery_wrapped_mk"]),
            created_at=str(data.get("created_at") or ""),
            name_binding=str(data.get("name_binding") or "global"),
        )

    def to_bytes(self) -> bytes:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2).encode("utf-8")

    @classmethod
    def from_bytes(cls, data: bytes) -> "VaultConfig":
        return cls.from_dict(json.loads(data.decode("utf-8")))


def encode_recovery_key(raw: bytes) -> str:
    text = base64.b32encode(raw).decode("ascii").rstrip("=")
    return "-".join(text[i:i + 4] for i in range(0, len(text), 4))


def decode_recovery_key(text: str) -> bytes:
    cleaned = "".join(ch for ch in (text or "").upper() if ch.isalnum())
    pad = (-len(cleaned)) % 8
    try:
        raw = base64.b32decode(cleaned + "=" * pad)
    except Exception as exc:
        raise CryptError("恢复密钥格式不正确") from exc
    if len(raw) != 16:
        raise CryptError("恢复密钥长度不正确")
    return raw


class Vault:
    def __init__(self, mk: bytes, config: VaultConfig):
        if len(mk) != 32:
            raise CryptError("主密钥长度不正确")
        self.mk = mk
        self.config = config
        self.header_key = derive_header_key(mk)
        self.name_key = derive_name_key(mk)

    @classmethod
    def create(cls, password: str, *, kdf: dict | None = None,
               name_binding: str = "global") -> tuple["Vault", str]:
        if not password or len(password) < 4:
            raise CryptError("保险库密码至少 4 个字符")
        params = {**DEFAULT_KDF, **(kdf or {})}
        mk = secrets.token_bytes(32)
        salt = secrets.token_bytes(16)
        recovery_raw = secrets.token_bytes(16)
        recovery_salt = secrets.token_bytes(16)
        kek = kdf_derive(password, salt, params)
        rec_kek = kdf_derive(recovery_raw, recovery_salt, params)
        cfg = VaultConfig(
            version=1,
            vault_id=secrets.token_hex(16),
            chunk_size=CHUNK_SIZE,
            kdf=params,
            salt=salt,
            wrapped_mk=_wrap_key(kek, mk),
            recovery_salt=recovery_salt,
            recovery_wrapped_mk=_wrap_key(rec_kek, mk),
            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            name_binding=name_binding,
        )
        return cls(mk, cfg), encode_recovery_key(recovery_raw)

    @classmethod
    def unlock(cls, config: VaultConfig, password: str) -> "Vault":
        kek = kdf_derive(password, config.salt, config.kdf)
        mk = _unwrap_key(kek, config.wrapped_mk)
        return cls(mk, config)

    @classmethod
    def unlock_with_recovery(cls, config: VaultConfig, recovery_text: str) -> "Vault":
        raw = decode_recovery_key(recovery_text)
        kek = kdf_derive(raw, config.recovery_salt, config.kdf)
        mk = _unwrap_key(kek, config.recovery_wrapped_mk)
        return cls(mk, config)

    def change_password(self, new_password: str, *, kdf: dict | None = None) -> VaultConfig:
        if not new_password or len(new_password) < 4:
            raise CryptError("保险库密码至少 4 个字符")
        params = {**self.config.kdf, **(kdf or {})}
        salt = secrets.token_bytes(16)
        kek = kdf_derive(new_password, salt, params)
        cfg = VaultConfig(
            version=self.config.version,
            vault_id=self.config.vault_id,
            chunk_size=self.config.chunk_size,
            kdf=params,
            salt=salt,
            wrapped_mk=_wrap_key(kek, self.mk),
            recovery_salt=self.config.recovery_salt,
            recovery_wrapped_mk=self.config.recovery_wrapped_mk,
            created_at=self.config.created_at,
            name_binding=self.config.name_binding,
        )
        self.config = cfg
        return cfg

    def encrypt_name(self, name: str) -> str:
        return encrypt_name(name, self.name_key)

    def decrypt_name(self, cipher_name: str) -> str:
        return decrypt_name(cipher_name, self.name_key)

    def encrypt_file(self, src, dst) -> tuple[int, int]:
        return encrypt_file(src, dst, self.mk, self.config.chunk_size)

    def decrypt_file(self, src, dst) -> int:
        return decrypt_file(src, dst, self.mk)

    def parse_header(self, header: bytes) -> FileHeader:
        return parse_header(header, self.mk)


# ---------- DPAPI local key cache ----------

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_call(func_name: str, data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    func = getattr(crypt32, func_name)
    func.argtypes = [
        ctypes.POINTER(_DATA_BLOB), ctypes.c_wchar_p,
        ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_DATA_BLOB),
    ]
    func.restype = ctypes.c_bool
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DATA_BLOB()
    if func_name == "CryptProtectData":
        ok = func(ctypes.byref(blob_in), "PanshFS vault", None, None, None, 0, ctypes.byref(blob_out))
    else:
        ok = func(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out))
    if not ok:
        raise CryptError(f"DPAPI {func_name} 失败")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def dpapi_protect(data: bytes) -> bytes:
    return _dpapi_call("CryptProtectData", data)


def dpapi_unprotect(data: bytes) -> bytes:
    return _dpapi_call("CryptUnprotectData", data)


def dpapi_cache_path(data_dir: Path | str) -> Path:
    return Path(data_dir) / "vault" / "mk.dpapi"


def save_dpapi_cache(vault: Vault, data_dir: Path | str) -> Path:
    path = dpapi_cache_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    blob = dpapi_protect(vault.mk)
    payload = {
        "vault_id": vault.config.vault_id,
        "blob": _b64(blob),
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def load_dpapi_cache(config: VaultConfig, data_dir: Path | str) -> Vault | None:
    path = dpapi_cache_path(data_dir)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("vault_id") != config.vault_id:
            return None
        mk = dpapi_unprotect(_unb64(payload["blob"]))
        return Vault(mk, config)
    except Exception:
        return None


def clear_dpapi_cache(data_dir: Path | str) -> None:
    try:
        dpapi_cache_path(data_dir).unlink()
    except OSError:
        pass
