"""Create encrypted shares whose files can be copied by AnyShare unchanged."""
from __future__ import annotations

import base64
import secrets
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import httpx

import pansh_crypt as pc
import pansh_paths as paths
from pansh_api import PanshAPI
from pansh_content import file_share_password, matching_share_password, read_remote_range
from pansh_file_operations import (CloudItem, download_file, inspect_file, inspect_prefix,
                                   read_file_prefix, require_current, resolve_item)
from pansh_keys import Key, KeyState, KeyStore, decode_key_text
from pansh_manifests import FolderShares, MANIFEST_PREFIX, MAX_MANIFEST_BYTES, is_manifest, manifest_entry


@dataclass(frozen=True)
class ShareSource:
    item: CloudItem
    encrypted: bool
    unlocked: bool
    keys: tuple[Key, ...] = ()
    generated_key: str = field(default="", repr=False)
    existing_key: str = field(default="", repr=False)


def _walk(api: PanshAPI, folder: CloudItem, shares: FolderShares):
    """Yield files and their cloud-relative paths without changing names."""
    pending = [(folder, "")]
    visited = set()
    while pending:
        directory, prefix = pending.pop()
        if directory.docid in visited:
            continue
        visited.add(directory.docid)
        listing = api.list_dir(directory.docid)
        shares.remember(directory.remote, listing)
        for entry in listing.get("dirs", []):
            name = entry["name"]
            item = CloudItem.from_metadata(f"{directory.remote}/{name}", name, entry)
            pending.append((item, prefix + name + "/"))
        for entry in listing.get("files", []):
            name = entry["name"]
            if not is_manifest(name):
                item = CloudItem.from_metadata(f"{directory.remote}/{name}", name, entry)
                yield item, prefix + name


def share_source(api: PanshAPI, path: str) -> ShareSource:
    source = resolve_item(api, path)
    store = KeyStore()
    try:
        with httpx.Client(follow_redirects=True) as client:
            shares = FolderShares(api, client)
            state = store.snapshot()
            files = _walk(api, source, shares) if source.is_dir else ((source, source.name),)
            # Folder links can contain a mixture of encrypted and plaintext files.
            found = False
            generated_key = existing_key = ""
            for item, _ in files:
                prefix = read_file_prefix(api, client, item)
                protection = inspect_prefix(item, prefix, state, shares)
                if protection.ciphertext:
                    found = True
                    if protection.match is None:
                        return ShareSource(source, True, False)
                    if not source.is_dir:
                        match = protection.match
                        generated_key = file_share_password(match.master_key or match.header.content_key, item.docid)
                        if pc.has_share_slot(prefix):
                            existing_key = matching_share_password(
                                prefix, (generated_key, *(key.export_text() for key in state.keys))
                            ) or ""
            return ShareSource(source, found, True, state.keys if found else (), generated_key, existing_key)
    finally:
        store.close()


def _share_file(api: PanshAPI, client: httpx.Client, item: CloudItem, state: KeyState,
                shares: FolderShares, password: str, *, replace_slot=False) -> str:
    with paths.cloud_write_lock(item.docid):
        require_current(api, item)
        prefix = read_file_prefix(api, client, item)
        protection = inspect_prefix(item, prefix, state, shares)
        match = protection.match
        if match is None:
            raise pc.CryptError("缺少此文件的解密密钥，或者文件已修改")
        # If the original ciphertext already opens with the selected key, it
        # can be copied as a single file without installing a separate slot.
        if match.owns_header and match.key.export_text() == password:
            return password
        header = match.header
        if matching_share_password(prefix, (password,)):
            return password
        if pc.has_share_slot(prefix) and not replace_slot:
            raise ExistingShareKey("此文件使用了另一把分享密钥。更换后，持旧分享密钥的人可能无法解锁从原链接转存的新副本。")
        paths.ensure_dirs()
        with tempfile.TemporaryDirectory(prefix="share-", dir=paths.TMP_DIR) as temp:
            src, dst = Path(temp) / "stored", Path(temp) / "shared"
            download_file(api, client, item, src)
            pc.patch_share_slot_using_header(src, dst, header, password, item.name)
            require_current(api, item)
            api.upload(str(dst), None, None, existing_docid=item.docid, rev=item.rev)
        return password


def _share_folder(api: PanshAPI, client: httpx.Client, item: CloudItem, state: KeyState,
                  shares: FolderShares, password: str) -> str:
    if not 8 <= len(password) <= 1024:
        raise pc.CryptError("加密分享密码须为 8–1024 个字符")
    require_current(api, item)
    entries = []
    for child, relative in _walk(api, item, shares):
        protection = inspect_file(api, client, child, state, shares)
        if protection.ciphertext:
            if protection.match is None:
                raise pc.CryptError(f"缺少「{child.name}」的解密密钥")
            entries.append(manifest_entry(relative, relative, protection.match.header))
    if not entries:
        raise pc.CryptError("文件夹内容已变化，请重新选择")
    manifest = pc.encrypt_manifest({"version": 1, "root_name": item.name, "entries": entries}, password)
    if len(manifest) > MAX_MANIFEST_BYTES:
        raise pc.CryptError("文件夹包含的加密文件过多，请分别分享子文件夹")
    name = f"{MANIFEST_PREFIX}{secrets.token_hex(16)}.json"
    paths.ensure_dirs()
    with tempfile.TemporaryDirectory(prefix="share-", dir=paths.TMP_DIR) as temp:
        output = Path(temp) / name
        output.write_bytes(manifest)
        api.upload(str(output), item.docid, name)
    return password


class ExistingShareKey(pc.CryptError):
    pass


def prepare_encrypted_share(api: PanshAPI, path: str, expected: CloudItem, password: str, *, replace_slot=False) -> CloudItem:
    decode_key_text(password)
    item = resolve_item(api, path)
    if expected != item:
        raise pc.CryptError("文件已经修改，请重新选择分享目标")
    store = KeyStore()
    try:
        with httpx.Client(follow_redirects=True) as client:
            shares = FolderShares(api, client)
            if item.is_dir:
                _share_folder(api, client, item, store.snapshot(), shares, password)
            else:
                _share_file(api, client, item, store.snapshot(), shares, password, replace_slot=replace_slot)
        paths.refresh_explorer(path, remote_change=True)
        return resolve_item(api, path) if not item.is_dir else item
    finally:
        store.close()


# ---------- receiver side ----------

def shared_file_header(header: bytes, text: str) -> tuple[pc.FileHeader, str]:
    """Open a single-file link using either its file key or a share slot."""
    try:
        key = decode_key_text(text)
    except pc.CryptError as exc:
        raise pc.WrongPassword("加密分享密钥格式不正确") from exc
    try:
        return pc.parse_header(header, key), ""
    except pc.WrongPassword:
        if not pc.has_share_slot(header):
            raise
    info = pc.parse_share_slot(header, text)
    name = info.pop("name")
    return pc.FileHeader(pc.VERSION, **info, has_share=True), name


def fetch_item_header(session, item) -> bytes:
    """Fetch the first HEADER_SIZE bytes of a shared file (recipient side)."""
    import pansh_link as pl
    auth = pl.get_download_auth(session, item)
    with httpx.Client(headers=auth.headers, follow_redirects=True) as client:
        return read_remote_range(client, auth.url, 0, pc.HEADER_SIZE, timeout=60)


def folder_manifest_item(children: list) -> object | None:
    for item in children:
        if getattr(item, "is_dir", False):
            continue
        if is_manifest(getattr(item, "display_name", "")) or is_manifest(getattr(item, "name", "")):
            return item
    return None


def find_entry(manifest: dict, cipher_rel_path: str) -> dict | None:
    for entry in manifest.get("entries", []):
        if entry.get("cipher_path") == cipher_rel_path:
            return entry
    return None


def entry_params(entry: dict) -> dict:
    return {
        "content_key": base64.b64decode(entry["content_key"]),
        "header_nonce": base64.b64decode(entry["header_nonce"]),
        "chunk_size": int(entry["chunk_size"]),
        "plaintext_size": int(entry["size"]),
        "total_chunks": int(entry["total_chunks"]),
    }


def decrypt_downloaded_file(cipher_path: str | Path, dest_path: str | Path,
                            entry: dict) -> int:
    return pc.decrypt_file_with_params(cipher_path, dest_path, **entry_params(entry))


def decrypt_single_file(cipher_path: str | Path, dest_path: str | Path, share_key: str) -> None:
    with open(cipher_path, "rb") as handle:
        header, _ = shared_file_header(handle.read(pc.HEADER_SIZE), share_key)
    pc.decrypt_file_using_header(cipher_path, dest_path, header)
