"""Explicit encryption, key changes and decryption of an AnyShare object."""
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from tempfile import TemporaryDirectory

import httpx

import pansh_crypt as crypto
import pansh_paths as paths
from pansh_api import PanshAPI
from pansh_content import CipherMatch, match_saved_keys, read_remote_range
from pansh_keys import KeyState, KeyStore
from pansh_manifests import FolderShares
from pansh_names import locked_names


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
        if not name.casefold().endswith(paths.LOCKED_SUFFIX):
            raise
        parent = remote.rsplit("/", 1)[0]
        listing = api.list_dir(api.resolve(parent)["docid"])
        files = listing.get("files", [])
        aliases = locked_names(files, listing.get("dirs", []))
        for entry in files:
            if aliases[entry["docid"]] != name:
                continue
            original = entry["name"]
            candidate = f"{parent}/{original}"
            item = CloudItem.from_metadata(candidate, original, api.resolve(candidate))
            with httpx.Client(follow_redirects=True) as client:
                if crypto.is_ciphertext(read_file_prefix(api, client, item), item.size):
                    return item
            break
        raise


@dataclass(frozen=True)
class FileProtection:
    ciphertext: bool
    match: CipherMatch | None = None


def read_file_prefix(api: PanshAPI, client: httpx.Client, item: CloudItem) -> bytes:
    if item.size < crypto.HEADER_SIZE:
        return b""
    data = read_remote_range(client, api.download_url(item.docid), 0, crypto.HEADER_SIZE, timeout=10)
    if len(data) != crypto.HEADER_SIZE:
        raise crypto.CorruptData("远程文件头未完整读取，请重试")
    return data


def inspect_file(api: PanshAPI, client: httpx.Client, item: CloudItem, state: KeyState,
                 shares: FolderShares) -> FileProtection:
    return inspect_prefix(item, read_file_prefix(api, client, item), state, shares)


def inspect_prefix(item: CloudItem, data: bytes, state: KeyState, shares: FolderShares) -> FileProtection:
    if not crypto.is_ciphertext(data, item.size):
        return FileProtection(False)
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


def transform_file(path: str, expected: CloudItem, *, key_id: str | None) -> None:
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
            key = next((key for key in state.keys if key.id == key_id), None)
            if key_id is not None and key is None:
                raise crypto.CryptError("上传密钥已移除，请重新选择")
            if key is None and not protected.ciphertext:
                raise crypto.CryptError("此文件已是明文")
            if protected.ciphertext and protected.match is None:
                raise crypto.CryptError("没有能解密此文件的密钥，请先在加密设置中导入")
            if key is not None and protected.match and protected.match.owns_header and protected.match.key.id == key.id:
                raise crypto.CryptError("文件已经使用该密钥")
            with TemporaryDirectory(prefix="transform-", dir=paths.TMP_DIR) as temp:
                stored, plaintext, output = (Path(temp) / name for name in ("stored", "plaintext", "output"))
                download_file(api, client, item, stored)
                if protected.match:
                    crypto.decrypt_file_using_header(stored, plaintext, protected.match.header)
                else:
                    plaintext = stored
                if key is not None:
                    crypto.encrypt_file(plaintext, output, key.encryption_key)
                else:
                    output = plaintext
                require_current(api, item)
                api.upload(str(output), None, None, existing_docid=item.docid, rev=item.rev)
        paths.refresh_explorer(path, remote_change=True)
    finally:
        if store is not None:
            store.close()
        api.close()
