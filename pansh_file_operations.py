"""Explicit encryption, key changes and decryption of an AnyShare object."""
import logging
import os
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from tempfile import TemporaryDirectory

import httpx

import pansh_crypt as crypto
import pansh_paths as paths
from pansh_api import PanshAPI
from pansh_content import CipherMatch, match_saved_keys, read_remote_range
from pansh_keys import Key, KeyState, KeyStore
from pansh_manifests import FolderShares
from pansh_names import (alias_target, available_name, encrypted_name, file_view_names,
                         has_locked_suffix, strip_locked_suffix)


@dataclass(frozen=True)
class CloudItem:
    remote: str
    name: str
    docid: str
    rev: str
    size: int
    modified: int

    @property
    def is_dir(self) -> bool:
        return self.size == -1

    @classmethod
    def from_metadata(cls, remote: str, name: str, info: dict):
        is_dir = info.get("type") in ("dir", "folder") or info.get("size") == -1
        return cls(remote, name, info["docid"], info.get("rev") or "", -1 if is_dir else int(info.get("size") or 0),
                   info.get("modified") or 0)


def resolve_item(api: PanshAPI, path: str) -> CloudItem:
    win = PureWindowsPath(path)
    if win.drive.upper() != paths.MOUNT.upper() or not win.is_absolute() or ".." in win.parts:
        raise crypto.CryptError(f"请选择 {paths.MOUNT} 盘中的文件或文件夹")
    parts = win.parts[1:]
    remote = api.home
    name = parts[-1] if parts else paths.MOUNT
    if parts:
        remote += "/" + "/".join(parts)
    try:
        return CloudItem.from_metadata(remote, name, api.resolve(remote))
    except FileNotFoundError:
        if not parts:
            raise
        parent = remote.rsplit("/", 1)[0]
        listing = api.list_dir(api.resolve(parent)["docid"])
        files = listing.get("files", [])
        entry = alias_target(name, files, file_view_names(files, listing.get("dirs", [])))
        if entry:
            original = entry["name"]
            candidate = f"{parent}/{original}"
            item = CloudItem.from_metadata(candidate, original, api.resolve(candidate))
            # Keep old mounted paths usable after the keyring changes. Never
            # resolve an alias of a plaintext object just because of its suffix.
            with httpx.Client(follow_redirects=True) as client:
                if crypto.is_ciphertext(read_file_prefix(api, client, item), item.size):
                    return item
        raise


@dataclass(frozen=True)
class FileProtection:
    ciphertext: bool
    match: CipherMatch | None = None


def _prepare_output(source: Path, work: Path, protected: FileProtection, key: Key | None) -> Path:
    plain = source
    if protected.match:
        plain = work / "plaintext"
        crypto.decrypt_file_using_header(source, plain, protected.match.header)
    if key is None:
        return plain
    output = work / "output"
    crypto.encrypt_file(plain, output, key.encryption_key)
    return output


def _check_selection(protected: FileProtection, key: Key | None) -> None:
    if key is None and not protected.ciphertext:
        raise crypto.CryptError("此文件已是明文")
    if protected.ciphertext and protected.match is None:
        raise crypto.CryptError("没有能解密此文件的密钥，请先在加密设置中导入")
    if key is not None and protected.match and protected.match.owns_header and protected.match.key.id == key.id:
        raise crypto.CryptError("文件已经使用该密钥")


def change_local_encryption(source: Path, *, key_id: str | None) -> Path:
    """Replace a local file from the key store, without accessing AnyShare."""
    source = source.resolve(strict=True)
    if not source.is_file():
        raise crypto.CryptError("请选择一个本地文件")
    with paths.cloud_write_lock(str(source).casefold()):
        expected = source.stat()
        store = KeyStore()
        try:
            state = store.snapshot()
        finally:
            store.close()
        key = _selected_key(state, key_id)
        protected = inspect_local_file(source, state)
        _check_selection(protected, key)
        with TemporaryDirectory(prefix=".panshfs-", dir=source.parent) as temp:
            output = _prepare_output(source, Path(temp), protected, key)
            actual = source.stat()
            if (actual.st_ino, actual.st_size, actual.st_mtime_ns) != (
                    expected.st_ino, expected.st_size, expected.st_mtime_ns):
                raise crypto.CryptError("本地文件已修改，请重新打开此操作")
            if key is None:
                name = strip_locked_suffix(source.name)
            elif protected.ciphertext:
                name = source.name
            else:
                name = encrypted_name(source.name)
            if name == source.name:
                os.replace(output, source)
                return source

            occupied = {item.name.casefold() for item in source.parent.iterdir()}
            while True:
                dest = source.with_name(available_name(name, occupied))
                try:
                    output.rename(dest)  # Windows refuses to replace an occupied destination.
                    break
                except FileExistsError:
                    occupied.add(dest.name.casefold())
            try:
                source.unlink()
            except OSError:
                dest.unlink(missing_ok=True)
                raise
            return dest


def inspect_local_file(source: Path, state: KeyState) -> FileProtection:
    if not has_locked_suffix(source.name):
        return FileProtection(False)
    with source.open("rb") as handle:
        prefix = handle.read(crypto.HEADER_SIZE)
    size = source.stat().st_size
    if not crypto.is_ciphertext(prefix, size):
        raise crypto.CryptError("此 .psfenc 文件不是有效的 PanshFS 密文")
    return FileProtection(True, match_saved_keys(prefix, size, state))


def read_file_prefix(api: PanshAPI, client: httpx.Client, item: CloudItem) -> bytes:
    if item.size < crypto.HEADER_SIZE:
        return b""
    data = read_remote_range(client, api.download_url(item.docid), 0, crypto.HEADER_SIZE, timeout=10)
    if len(data) != crypto.HEADER_SIZE:
        raise crypto.CorruptData("远程文件头未完整读取，请重试")
    return data


def inspect_file(api: PanshAPI, client: httpx.Client, item: CloudItem, state: KeyState,
                 shares: FolderShares) -> FileProtection:
    if not has_locked_suffix(item.name):
        return FileProtection(False)
    return inspect_prefix(item, read_file_prefix(api, client, item), state, shares)


def inspect_prefix(item: CloudItem, data: bytes, state: KeyState, shares: FolderShares) -> FileProtection:
    if not has_locked_suffix(item.name):
        return FileProtection(False)
    if not crypto.is_ciphertext(data, item.size):
        raise crypto.CryptError("此 .psfenc 文件不是有效的 PanshFS 密文")
    authenticated = match_saved_keys(data, item.size, state)
    if authenticated is None:
        authenticated = shares.match(item.remote, data, item.size, state)
    return FileProtection(True, authenticated)


def require_current(api: PanshAPI, item: CloudItem) -> None:
    current = CloudItem.from_metadata(item.remote, item.name, api.resolve(item.remote))
    if (current.docid, current.rev, current.size, current.modified) != (item.docid, item.rev, item.size, item.modified):
        raise crypto.CryptError("文件已在其他窗口或设备修改，请重新打开此操作")


def download_file(api: PanshAPI, client: httpx.Client, item: CloudItem, dest: Path) -> None:
    with client.stream("GET", api.download_url(item.docid), timeout=120) as response:
        response.raise_for_status()
        with dest.open("wb") as file:
            for data in response.iter_bytes(1024 * 1024):
                file.write(data)
    if dest.stat().st_size != item.size:
        raise crypto.CorruptData("下载的版本与所选文件大小不符，请重试")


def upload_named_revision(api: PanshAPI, item: CloudItem, source: Path, name: str,
                          *, number_conflicts: bool = False) -> CloudItem:
    """Keep the object ID while processing a cloud rename and content change."""
    size = source.stat().st_size
    require_current(api, item)
    parent = item.remote.rpartition("/")[0]
    renamed = name != item.name
    if renamed:
        if number_conflicts:
            directory = api.list_dir(api.resolve(parent)["docid"])
            occupied = {entry["name"].casefold() for entry in directory.get("files", []) + directory.get("dirs", [])
                        if entry["docid"] != item.docid}
            while True:
                candidate = available_name(name, occupied)
                try:
                    api.rename(item.docid, candidate)
                    name = candidate
                    break
                except FileExistsError:
                    occupied.add(candidate.casefold())
        else:
            api.rename(item.docid, name)
    remote = f"{parent}/{name}"
    try:
        docid, rev = api.upload(str(source), None, None, existing_docid=item.docid, rev=item.rev)
    except Exception:
        if renamed:
            try:
                current = api.resolve(remote)
                if current["docid"] == item.docid and (current.get("rev") or "") == item.rev:
                    api.rename(item.docid, item.name)
            except Exception:
                logging.exception("Unable to restore filename after failed upload: %s", remote)
        raise
    return CloudItem(remote, name, docid, rev, size, item.modified)


def _selected_key(state: KeyState, key_id: str | None) -> Key | None:
    key = next((key for key in state.keys if key.id == key_id), None)
    if key_id is not None and key is None:
        raise crypto.CryptError("所选密钥已被移除，请重新选择")
    return key


def transform_file(path: str, expected: CloudItem, *, key_id: str | None) -> CloudItem:
    """Replace one object in place, leaving the cloud untouched on local failures."""
    api = PanshAPI()
    store = None
    try:
        store = KeyStore()
        paths.ensure_dirs()
        with paths.cloud_write_lock(expected.docid), httpx.Client(follow_redirects=True) as client:
            item = resolve_item(api, path)
            if item != expected:
                raise crypto.CryptError("文件已修改，请重新打开此操作")
            state = store.snapshot()
            protected = inspect_file(api, client, item, state, FolderShares(api, client))
            key = _selected_key(state, key_id)
            _check_selection(protected, key)
            if key is None:
                name = strip_locked_suffix(item.name)
            else:
                name = item.name if protected.ciphertext else encrypted_name(item.name)
            with TemporaryDirectory(prefix="transform-", dir=paths.TMP_DIR) as temp:
                work = Path(temp)
                stored = work / "stored"
                download_file(api, client, item, stored)
                output = _prepare_output(stored, work, protected, key)
                updated = upload_named_revision(api, item, output, name, number_conflicts=key is None)
        paths.refresh_explorer(path, remote_change=True)
        return updated
    finally:
        if store is not None:
            store.close()
        api.close()
