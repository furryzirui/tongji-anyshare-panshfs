"""Resolve encrypted folder-share instructions after a server-side transfer."""
import base64
import binascii
import logging
import threading
import time
from dataclasses import dataclass

import httpx

import pansh_crypt as crypto
from pansh_api import ApiError, PanshAPI
from pansh_content import CipherMatch, read_remote_range, saved_share_passwords
from pansh_keys import KeyState, SHARE_PASSWORD

MANIFEST_PREFIX = ".panshfs-share-"
MAX_MANIFEST_BYTES = 8 * 1024 * 1024


def is_manifest(name: str) -> bool:
    return name == crypto.SHARE_MANIFEST or (name.startswith(MANIFEST_PREFIX) and name.endswith(".json"))


def manifest_entry(server_path: str, display_path: str, header: crypto.FileHeader) -> dict:
    return {
        "cipher_path": server_path,
        "path": display_path,
        "size": header.plaintext_size,
        "chunk_size": header.chunk_size,
        "total_chunks": header.total_chunks,
        "content_key": base64.b64encode(header.content_key).decode("ascii"),
        "file_id": base64.b64encode(header.file_id).decode("ascii"),
        "header_nonce": base64.b64encode(header.header_nonce).decode("ascii"),
    }


@dataclass(frozen=True)
class ManifestFile:
    header: crypto.FileHeader
    name: str


def _entry(raw: dict) -> ManifestFile:
    if not isinstance(raw, dict):
        raise ValueError("invalid manifest entry")
    file_id = base64.b64decode(raw["file_id"], validate=True)
    nonce = base64.b64decode(raw["header_nonce"], validate=True)
    key = base64.b64decode(raw["content_key"], validate=True)
    chunk, size, count = (raw[field] for field in ("chunk_size", "size", "total_chunks"))
    if (len(file_id) != 16 or len(nonce) != crypto.NONCE_SIZE or len(key) != 32
            or not all(type(value) is int for value in (chunk, size, count))
            or not 4096 <= chunk <= 4 * 1024 * 1024 or not 0 <= size < 2**64
            or count != (size + chunk - 1) // chunk):
        raise ValueError("invalid manifest entry")
    name = str(raw.get("path", "")).rsplit("/", 1)[-1]
    return ManifestFile(crypto.FileHeader(crypto.VERSION, chunk, file_id, nonce, key, size, count, has_share=True), name)


class FolderShares:
    def __init__(self, api: PanshAPI, client: httpx.Client):
        self.api = api
        self.client = client
        self._lock = threading.Lock()
        self._entries: dict[tuple, tuple[float, dict[tuple[bytes, bytes], ManifestFile]]] = {}
        self._folders: dict[str, tuple[float, list[dict]]] = {}

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._folders.clear()

    def remember(self, folder: str, listing: dict) -> None:
        manifests = [item for item in listing.get("files", []) if is_manifest(item.get("name", ""))]
        with self._lock:
            if len(self._folders) >= 512:
                self._folders.clear()
            self._folders[folder] = (time.monotonic(), manifests)

    def _get_folder(self, folder: str, state: KeyState, passwords: tuple[str, ...]):
        now = time.monotonic()
        cache_key = (folder, tuple(key.id for key in state.keys if key.kind == SHARE_PASSWORD))
        # Keep misses single-flight so a folder listing does not run its KDF once per file.
        with self._lock:
            hit = self._entries.get(cache_key)
            if hit and now - hit[0] < 45:
                return hit[1]
            listing = self._folders.get(folder)
            if listing and now - listing[0] < 45:
                manifests = listing[1]
            else:
                directory = self.api.resolve(folder)
                manifests = [item for item in self.api.list_dir(directory["docid"]).get("files", [])
                             if is_manifest(item.get("name", ""))]
            entries = {}
            for item in manifests:
                try:
                    size = int(item.get("size") or 0)
                    if not 0 < size <= MAX_MANIFEST_BYTES:
                        continue
                    url = self.api.download_url(item["docid"])
                    blob = read_remote_range(self.client, url, 0, size, timeout=10)
                    for password in passwords:
                        try:
                            manifest = crypto.decrypt_manifest(blob, password)
                        except crypto.WrongPassword:
                            continue
                        for raw in manifest.get("entries", []):
                            record = _entry(raw)
                            header = record.header
                            entries[(header.file_id, header.header_nonce)] = record
                        break
                except (ApiError, OSError, httpx.HTTPError, ValueError, KeyError, TypeError,
                        AttributeError, binascii.Error, crypto.CryptError):
                    logging.info("could not use an encrypted folder manifest", exc_info=True)
            if len(self._entries) >= 256:
                self._entries.clear()
            self._entries[cache_key] = (now, entries)
        return entries

    def match(self, remote: str, prefix: bytes, size: int, state: KeyState) -> CipherMatch | None:
        passwords = saved_share_passwords(state)
        if not passwords:
            return None
        chunk_size, file_id, nonce = crypto.parse_base_prefix(prefix)
        folder = remote.rsplit("/", 1)[0]
        while folder == self.api.home or folder.startswith(self.api.home + "/"):
            record = self._get_folder(folder, state, passwords).get((file_id, nonce))
            if record and record.header.chunk_size == chunk_size and crypto.cipher_size(record.header) == size:
                return CipherMatch(record.header, shared_name=record.name)
            folder = folder.rpartition("/")[0]
        return None
