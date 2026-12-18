"""PanshFS version 2 envelope encryption.

An authenticated file header contains a random file key, the plaintext size,
and the number of chunks. The header has a separate slot for encrypted shares.
Each body record contains a 12-byte nonce, ciphertext and a 16-byte tag. Its
associated data binds it to the header nonce, chunk index and chunk count.

Encrypted empty files have an authenticated header and zero chunks.
"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import secrets
import struct
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"PFSENC02"
VERSION = 2
PASSPHRASE_HEADER = 0x01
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
HKDF_HEADER_INFO = b"panshfs-v1 header"

DEFAULT_KDF = {"name": "argon2id", "time_cost": 3, "memory_cost": 65536, "parallelism": 1}
EncryptionKey = bytes | str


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
    content_key: bytes = field(repr=False)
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


def _header_key(secret: EncryptionKey, file_id: bytes, flags: int) -> bytes:
    if flags & ~PASSPHRASE_HEADER:
        raise CorruptData("不支持的加密文件头标记")
    if (flags == PASSPHRASE_HEADER) != isinstance(secret, str):
        raise WrongPassword("文件头密钥不匹配")
    if isinstance(secret, str):
        secret = kdf_derive(secret, file_id)
    return derive_header_key(secret)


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


# ---------- file header / chunks ----------

def _header_prefix(chunk_size: int, file_id: bytes, header_nonce: bytes,
                   version: int = VERSION, flags: int = 0) -> bytes:
    return MAGIC + bytes([version, flags]) + struct.pack(">I", chunk_size) + file_id + header_nonce


def build_header(mk: EncryptionKey, content_key: bytes, plaintext_size: int, total_chunks: int,
                 chunk_size: int = CHUNK_SIZE, *, file_id: bytes | None = None,
                 header_nonce: bytes | None = None, share_slot: bytes | None = None) -> bytes:
    file_id = file_id or secrets.token_bytes(16)
    header_nonce = header_nonce or secrets.token_bytes(NONCE_SIZE)
    flags = PASSPHRASE_HEADER if isinstance(mk, str) else 0
    prefix = _header_prefix(chunk_size, file_id, header_nonce, flags=flags)
    payload = content_key + struct.pack(">QQ", plaintext_size, total_chunks)
    ct = AESGCM(_header_key(mk, file_id, flags)).encrypt(header_nonce, payload, prefix)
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


def has_share_slot(header: bytes) -> bool:
    try:
        parse_base_prefix(header)
        salt, _, _, ciphertext = _parse_share_fields(header)
    except CryptError:
        return False
    return any(salt) and any(ciphertext)


def parse_header(header: bytes, mk: EncryptionKey) -> FileHeader:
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
        payload = AESGCM(_header_key(mk, file_id, header[9])).decrypt(header_nonce, body, header[:42])
    except InvalidTag as exc:
        raise WrongPassword("文件头认证失败（密钥不匹配或文件被篡改）") from exc
    if len(payload) != HEADER_PAYLOAD_SIZE:
        raise CorruptData("文件头负载长度异常")
    content_key = payload[:32]
    plaintext_size, total_chunks = struct.unpack(">QQ", payload[32:48])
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


def plaintext_size_from_cipher(csize: int, chunk_size: int = CHUNK_SIZE) -> int:
    """Check record lengths and return the candidate plaintext size."""
    if csize == 0:
        return 0
    if csize < HEADER_SIZE:
        raise CorruptData("密文长度无效")
    body = csize - HEADER_SIZE
    full, rem = divmod(body, chunk_size + CHUNK_OVERHEAD)
    if rem == 0:
        return full * chunk_size
    if rem < CHUNK_OVERHEAD + 1:
        raise CorruptData("密文长度不是有效块结构")
    return full * chunk_size + (rem - CHUNK_OVERHEAD)


def cipher_size(header: FileHeader) -> int:
    return header.header_size + header.plaintext_size + header.total_chunks * CHUNK_OVERHEAD


def is_ciphertext(header: bytes, size: int) -> bool:
    try:
        chunk_size, _, _ = parse_base_prefix(header)
        plaintext_size_from_cipher(size, chunk_size)
    except CryptError:
        return False
    return True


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


def encrypt_file(src: str | Path, dst: str | Path, mk: EncryptionKey, chunk_size: int = CHUNK_SIZE,
                 *, share_password: str = "", share_name: str = "") -> FileHeader:
    """Encrypt src -> dst with a fresh file key and return its authenticated metadata."""
    src = Path(src)
    dst = Path(dst)
    size = src.stat().st_size
    total_chunks = (size + chunk_size - 1) // chunk_size
    content_key = secrets.token_bytes(32)
    file_id = secrets.token_bytes(16)
    header_nonce = secrets.token_bytes(NONCE_SIZE)
    slot = None
    if share_password:
        flags = PASSPHRASE_HEADER if isinstance(mk, str) else 0
        prefix = _header_prefix(chunk_size, file_id, header_nonce, flags=flags)
        slot = build_share_slot(prefix, content_key, size, total_chunks, share_name, share_password)
    header = build_header(mk, content_key, size, total_chunks, chunk_size, file_id=file_id,
                          header_nonce=header_nonce, share_slot=slot)
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        fout.write(header)
        for index in range(total_chunks):
            plain = fin.read(chunk_size)
            if len(plain) != min(chunk_size, size - index * chunk_size):
                raise CryptError("加密期间文件大小发生变化")
            fout.write(encrypt_chunk(content_key, header_nonce, index, total_chunks, plain))
        fout.flush()
        os.fsync(fout.fileno())
    salt, kdf, nonce, ciphertext = _parse_share_fields(header)
    return FileHeader(VERSION, chunk_size, file_id, header_nonce, content_key, size, total_chunks,
                      has_share=bool(share_password), share_salt=salt, share_kdf=kdf if share_password else None,
                      share_nonce=nonce, share_ct=ciphertext)


def decrypt_file(src: str | Path, dst: str | Path, mk: EncryptionKey) -> int:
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
    return decrypt_file_using_header(src, dst, header)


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
        # The unmodified cloud name is the source of truth for long names.
        name_bytes = b""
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


def patch_share_slot(src: str | Path, dst: str | Path, mk: EncryptionKey,
                     share_password: str, plaintext_name: str, *,
                     kdf: dict | None = None) -> None:
    with open(src, "rb") as handle:
        header = parse_header(handle.read(HEADER_SIZE), mk)
    patch_share_slot_using_header(src, dst, header, share_password, plaintext_name, kdf=kdf)


def patch_share_slot_using_header(src: str | Path, dst: str | Path, header: FileHeader,
                                  share_password: str, plaintext_name: str, *, kdf: dict | None = None) -> None:
    """Copy a verified ciphertext and replace its independent share slot."""
    src = Path(src)
    dst = Path(dst)
    with open(src, "rb") as fin:
        header_bytes = fin.read(HEADER_SIZE)
        prefix = parse_base_prefix(header_bytes)
        if prefix != (header.chunk_size, header.file_id, header.header_nonce) or src.stat().st_size != cipher_size(header):
            raise CorruptData("文件版本在分享期间发生变化")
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
    _check_share_kdf(kdf)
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


def decrypt_file_using_header(src: str | Path, dst: str | Path, header: FileHeader) -> int:
    src = Path(src)
    dst = Path(dst)
    csize = src.stat().st_size
    if header.plaintext_size == 0 and csize == 0:
        dst.write_bytes(b"")
        return 0
    if csize != cipher_size(header):
        raise CorruptData("密文大小与文件头不一致")
    total = 0
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        chunk_size, file_id, nonce = parse_base_prefix(fin.read(header.header_size))
        if chunk_size != header.chunk_size or nonce != header.header_nonce or (header.file_id and file_id != header.file_id):
            raise CorruptData("读取期间密文文件已经更改")
        for index in range(header.total_chunks):
            size = chunk_record_size(header, index)
            record = fin.read(size)
            if len(record) != size:
                raise CorruptData("密文被截断")
            plain = decrypt_chunk(header.content_key, header.header_nonce, index,
                                  header.total_chunks, record)
            fout.write(plain)
            total += len(plain)
    if total != header.plaintext_size:
        raise CorruptData("解密后大小不一致")
    return total


def decrypt_file_with_params(src: str | Path, dst: str | Path, *, content_key: bytes,
                             header_nonce: bytes, chunk_size: int,
                             plaintext_size: int, total_chunks: int) -> int:
    """Decrypt a PanshFS ciphertext file given chunk parameters (no master key)."""
    header = FileHeader(VERSION, chunk_size, b"", header_nonce, content_key,
                        plaintext_size, total_chunks)
    return decrypt_file_using_header(src, dst, header)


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
    if not isinstance(data, dict) or data.get("version") != 1:
        raise CryptError("不支持的加密分享清单版本")
    params = data.get("kdf") or DEFAULT_KDF
    _check_share_kdf(params)
    try:
        salt = _unb64(data["salt"])
        nonce = _unb64(data["nonce"])
        ct = _unb64(data["ciphertext"])
    except Exception as exc:
        raise CorruptData("加密分享清单损坏") from exc
    if len(salt) != 16 or len(nonce) != NONCE_SIZE or len(ct) < TAG_SIZE:
        raise CorruptData("加密分享清单的字段长度无效")
    key = kdf_derive(share_password, salt, params)
    try:
        raw = AESGCM(key).decrypt(nonce, ct, SHARE_MANIFEST_AAD)
    except InvalidTag as exc:
        raise WrongPassword("加密分享密码不正确") from exc
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise CorruptData("加密分享清单内容无效") from exc


def _check_share_kdf(params: dict) -> None:
    # Share parameters come from the stored header/manifest before authentication.
    if not isinstance(params, dict):
        raise CorruptData("加密分享 KDF 无效")
    name = params.get("name", "argon2id")
    if name == "argon2id":
        values = {**DEFAULT_KDF, **params}
        cost, memory, parallel = (values[key] for key in ("time_cost", "memory_cost", "parallelism"))
        if (all(type(value) is int for value in (cost, memory, parallel))
                and 1 <= cost <= 6 and 1 <= parallel <= 4 and 8 * parallel <= memory <= 131072):
            return
    elif name == "scrypt":
        n, r, p = (params.get(key, default) for key, default in (("n", 1 << 15), ("r", 8), ("p", 1)))
        if (all(type(value) is int for value in (n, r, p))
                and 2 <= n and n & (n - 1) == 0 and 1 <= r <= 16 and 1 <= p <= 4
                and n * r <= 1 << 20):
            return
    raise CorruptData("加密分享 KDF 参数超出范围")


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
        ok = func(ctypes.byref(blob_in), "PanshFS", None, None, None, 1, ctypes.byref(blob_out))
    else:
        ok = func(ctypes.byref(blob_in), None, None, None, None, 1, ctypes.byref(blob_out))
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
