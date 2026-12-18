"""WinFsp drive backed by Tongji AnyShare via the Pansh API.

Mounts as P: and exposes the cloud home. Reads download on demand into a local
cache; writes are buffered to a temp file and uploaded when the handle closes
(single request under 5 GiB, multipart above).
"""
import hashlib
import logging
import os
import shutil
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from copy import copy
from pathlib import Path, PureWindowsPath

import httpx
from winfspy import (
    BaseFileSystemOperations,
    FileSystem,
    FILE_ATTRIBUTE,
    NTStatusAccessDenied,
    NTStatusEndOfFile,
    NTStatusMediaWriteProtected,
    NTStatusError,
    NTStatusNotADirectory,
    NTStatusObjectNameNotFound,
)
from winfspy.plumbing.security_descriptor import SecurityDescriptor
from winfspy.plumbing.status import NTSTATUS
from winfspy.plumbing.win32_filetime import filetime_now

from pansh_api import ApiError, AuthRequiredError, PanshAPI
import pansh_crypt as pc
from pansh_content import (CipherMatch, encrypt_unless_ciphertext, file_share_password, match_saved_keys,
                           matching_share_password, read_remote_range)
from pansh_file_operations import CloudItem, upload_named_revision
from pansh_keys import Key, KeyState, KeyStore
from pansh_manifests import FolderShares, is_manifest
from pansh_names import alias_target, ciphertext_name, encrypted_name, file_view_names, has_locked_suffix, strip_locked_suffix
from pansh_notify import notify_upload_failure
from pansh_paths import (
    CACHE_DIR,
    DATA_DIR,
    LOG_DIR,
    MOUNT,
    TMP_DIR,
    cloud_write_lock,
    close_stop_event,
    create_stop_event,
    ensure_dirs,
    mount_marker,
    remote_change_stamp,
    wait_stop,
)

CACHE = CACHE_DIR
TMP = TMP_DIR
MOUNTPOINT = MOUNT
RANGE_THRESHOLD = 64 * 1024 * 1024  # above this, serve reads with HTTP Range
DEFAULT_SD = SecurityDescriptor.from_string("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)")
EPOCH_1601 = 11644473600
WRITE_ACCESS = 0x2 | 0x4 | 0x40000000  # data, append and generic write
FILE_DIRECTORY_FILE = 0x1
FSP_CLEANUP_DELETE = 0x01
# WinFsp can expose both storage attributes without changing the names, file
# type, or ability to delete a locked item. Explorer maps them in the status tab.
CIPHER_ATTRIBUTE = FILE_ATTRIBUTE.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
LOCKED_ATTRIBUTE = FILE_ATTRIBUTE.FILE_ATTRIBUTE_OFFLINE


def modified_to_filetime(modified_us: int) -> int:
    if not modified_us:
        return filetime_now()
    return int((modified_us / 1_000_000 + EPOCH_1601) * 10_000_000)


def round_up(value: int, unit: int = 4096) -> int:
    return ((value + unit - 1) // unit) * unit


def _index_number(docid: str) -> int:
    return int(hashlib.sha1(docid.encode()).hexdigest()[:8], 16) or 1


class Ctx:
    def __init__(self, path: str, docid: str, is_dir: bool, size: int, modified: int, rev: str = "",
                 *, display_name: str | None = None, parent_docid: str = ""):
        self.path = path
        self.docid = docid
        self.is_dir = is_dir
        self.size = size
        self.modified = modified
        self.rev = rev
        self.local_path: str | None = None
        self.temp = False
        self.dirty = False
        self.is_new = False
        self.parent_win: str | None = None
        self.orig_rev = ""
        self.display_name = display_name
        self.ciphertext = False
        self.protection_known = True
        self.remote_size = size
        self.parent_docid = parent_docid
        self.cipher_match: CipherMatch | None = None
        self.upload_key: Key | None = None
        self.share_password: str | None = None

    def attributes(self) -> int:
        if self.is_dir:
            return FILE_ATTRIBUTE.FILE_ATTRIBUTE_DIRECTORY
        attrs = FILE_ATTRIBUTE.FILE_ATTRIBUTE_ARCHIVE
        if self.ciphertext:
            attrs |= CIPHER_ATTRIBUTE
        if (self.ciphertext and self.cipher_match is None) or not self.protection_known:
            attrs |= LOCKED_ATTRIBUTE
        return attrs

    def info(self) -> dict:
        ft = modified_to_filetime(self.modified)
        return {
            "file_attributes": self.attributes(),
            "allocation_size": 0 if self.is_dir else round_up(self.size),
            "file_size": 0 if self.is_dir else self.size,
            "creation_time": ft,
            "last_access_time": ft,
            "last_write_time": ft,
            "change_time": ft,
            "index_number": _index_number(self.docid or self.path),
        }


class PanshFS(BaseFileSystemOperations):
    def __init__(self):
        super().__init__()
        CACHE.mkdir(parents=True, exist_ok=True)
        TMP.mkdir(parents=True, exist_ok=True)
        self.api = PanshAPI(logger=logging.info)
        self.keys = KeyStore(DATA_DIR)
        self._downloads = httpx.Client(follow_redirects=True)
        self._home = self.api.home
        self._lock = threading.RLock()
        self._download_locks = tuple(threading.Lock() for _ in range(64))
        self._url_cache: dict[tuple, tuple[float, str]] = {}
        self._path_cache: dict[tuple, tuple[float, Ctx | None]] = {}
        self._list_cache: dict[tuple, tuple[float, list[Ctx]]] = {}
        self._match_cache: dict[tuple, tuple[float, bool, CipherMatch | None]] = {}
        self._directory_names: dict[str, tuple[float, dict, dict]] = {}
        self._shares = FolderShares(self.api, self._downloads)
        self._last_remote_change = remote_change_stamp()
        self._uploads = threading.Condition()
        self._pending_uploads = 0

    def close_resources(self) -> None:
        self.keys.close()
        self._downloads.close()
        self.api.close()

    # ---------- helpers ----------

    def _check_remote_changes(self) -> None:
        stamp = remote_change_stamp()
        with self._lock:
            if self._last_remote_change != stamp:
                self._last_remote_change = stamp
                self._invalidate()
                self._url_cache.clear()
                self._match_cache.clear()
                self._shares.clear()

    @staticmethod
    def _key_ids(state: KeyState) -> tuple[str, ...]:
        return tuple(key.id for key in state.keys)

    def _inspect_content(self, ctx: Ctx, state: KeyState) -> Ctx:
        if ctx.is_dir or ctx.remote_size < pc.HEADER_SIZE or not has_locked_suffix(ctx.path):
            return ctx
        cache_key = (ctx.docid, ctx.rev, ctx.modified, ctx.remote_size, self._key_ids(state))
        now = time.monotonic()
        with self._lock:
            hit = self._match_cache.get(cache_key)
        if hit is not None and now - hit[0] < 45:
            _, ciphertext, match = hit
        else:
            try:
                data = self._remote_range(ctx, 0, pc.HEADER_SIZE, timeout=10)
                if len(data) != pc.HEADER_SIZE:
                    raise OSError("could not read a complete file header")
            except (ApiError, OSError, httpx.HTTPError):
                ctx.protection_known = False
                logging.info("header probe failed for %s", ctx.docid, exc_info=True)
                return ctx
            ciphertext = pc.is_ciphertext(data, ctx.remote_size)
            match = None
            if ciphertext:
                match = match_saved_keys(data, ctx.remote_size, state)
                if match is None:
                    try:
                        match = self._shares.match(ctx.path, data, ctx.remote_size, state)
                    except (ApiError, OSError, httpx.HTTPError):
                        logging.info("folder share probe failed for %s", ctx.docid, exc_info=True)
            with self._lock:
                if len(self._match_cache) >= 8192:
                    self._match_cache.clear()
                self._match_cache[cache_key] = (now, ciphertext, match)
        ctx.ciphertext = ciphertext
        ctx.cipher_match = match
        if match is not None:
            ctx.size = match.header.plaintext_size
        return ctx

    def _remote_path(self, win_path: str) -> str:
        rel = win_path.replace("\\", "/").strip("/")
        return f"{self._home}/{rel}" if rel else self._home

    @staticmethod
    def _split_win(win_path: str) -> tuple[str, str]:
        pure = PureWindowsPath(win_path)
        parent = str(pure.parent)
        if parent in (".", ""):
            parent = "\\"
        return parent, pure.name

    def _invalidate(self) -> None:
        with self._lock:
            self._path_cache.clear()
            self._list_cache.clear()
            self._directory_names.clear()

    def _metadata_ctx(self, remote: str, data: dict, name: str | None) -> Ctx:
        size = int(data.get("size") or 0)
        return Ctx(remote, data["docid"], size == -1, max(0, size), data.get("modified") or 0,
                   data.get("rev") or "", display_name=name)

    def _directory_metadata(self, parent: str, docid: str):
        now = time.monotonic()
        with self._lock:
            hit = self._directory_names.get(docid)
            if hit and now - hit[0] < 10:
                return hit[1], hit[2]
        data = self.api.list_dir(docid)
        files = data.get("files", [])
        names = file_view_names(files, data.get("dirs", []))
        self._shares.remember(parent, data)
        with self._lock:
            if len(self._directory_names) >= 256:
                self._directory_names.clear()
            self._directory_names[docid] = (time.monotonic(), data, names)
        return data, names

    def _resolve(self, win_path: str) -> Ctx:
        self._check_remote_changes()
        remote = self._remote_path(win_path)
        state = self.keys.snapshot()
        cache_key = (remote, self._key_ids(state), self._last_remote_change)
        now = time.monotonic()
        with self._lock:
            hit = self._path_cache.get(cache_key)
            if hit and now - hit[0] < 15:
                if hit[1] is None:
                    raise NTStatusObjectNameNotFound()
                return hit[1]
        parent, _, requested_name = remote.rpartition("/")
        try:
            data = self.api.resolve(remote)
        except FileNotFoundError:
            if remote == self._home or not parent:
                raise NTStatusObjectNameNotFound()
            try:
                parent_doc = self.api.resolve(parent)
            except FileNotFoundError:
                raise NTStatusObjectNameNotFound()
            listing, names = self._directory_metadata(parent, parent_doc["docid"])
            entry = alias_target(requested_name, listing.get("files", []), names)
            if entry:
                candidate = self._metadata_ctx(f"{parent}/{entry['name']}", entry, entry["name"])
                self._inspect_content(candidate, state)
                locked, unlocked = names[candidate.docid]
                if candidate.ciphertext and requested_name == (unlocked if candidate.cipher_match else locked):
                    candidate.display_name = requested_name
                    ctx = candidate
                else:
                    raise NTStatusObjectNameNotFound()
            else:
                with self._lock:
                    self._path_cache[cache_key] = (now, None)
                raise NTStatusObjectNameNotFound()
        else:
            name = data.get("name") or PureWindowsPath(win_path).name or None
            ctx = self._metadata_ctx(remote, data, name)
            self._inspect_content(ctx, state)
        if ctx.protection_known:
            with self._lock:
                if len(self._path_cache) >= 8192:
                    self._path_cache.clear()
                self._path_cache[cache_key] = (now, ctx)
        return ctx

    def _children(self, ctx: Ctx) -> list[Ctx]:
        self._check_remote_changes()
        state = self.keys.snapshot()
        cache_key = (ctx.docid, self._key_ids(state), self._last_remote_change)
        now = time.monotonic()
        with self._lock:
            hit = self._list_cache.get(cache_key)
            if hit and now - hit[0] < 10:
                return hit[1]
        data, names = self._directory_metadata(ctx.path, ctx.docid)
        items = []
        for item in data.get("dirs", []) + data.get("files", []):
            name = item.get("name", "")
            if not is_manifest(name):
                items.append(self._metadata_ctx(f"{ctx.path}/{name}", item, name))
        candidates = [item for item in items
                      if not item.is_dir and item.remote_size >= pc.HEADER_SIZE and has_locked_suffix(item.path)]
        if candidates:
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(lambda item: self._inspect_content(item, state), candidates))
        aliases = []
        for child in items:
            if child.ciphertext:
                locked, unlocked = names[child.docid]
                child.display_name = unlocked if child.cipher_match else locked
                if child.display_name != child.path.rsplit("/", 1)[-1]:
                    aliases.append(child)
        with self._lock:
            if len(self._list_cache) >= 256:
                self._list_cache.clear()
            if all(item.protection_known for item in items):
                now = time.monotonic()
                self._list_cache[cache_key] = (now, items)
                if len(self._path_cache) + len(items) + len(aliases) >= 8192:
                    self._path_cache.clear()
                key_ids = self._key_ids(state)
                for child in items:
                    self._path_cache[(child.path, key_ids, self._last_remote_change)] = (now, child)
                for child in aliases:
                    alias = f"{ctx.path}/{child.display_name}"
                    self._path_cache[(alias, key_ids, self._last_remote_change)] = (now, child)
        return items

    def _new_temp(self) -> str:
        TMP.mkdir(parents=True, exist_ok=True)
        path = TMP / uuid.uuid4().hex
        path.touch()
        return str(path)

    def _discard(self, ctx: Ctx) -> None:
        if ctx.local_path and ctx.temp:
            try:
                os.remove(ctx.local_path)
            except OSError:
                pass
        ctx.local_path = None

    def _cache_file(self, ctx: Ctx) -> Path:
        key = hashlib.sha1(
            f"{ctx.docid}|{ctx.rev}|{ctx.remote_size or ctx.size}|{ctx.modified}|{bool(ctx.cipher_match)}".encode()
        ).hexdigest()
        return CACHE / key

    def _download_url(self, ctx: Ctx) -> str:
        now = time.time()
        key = (ctx.docid, ctx.rev, ctx.remote_size or ctx.size)
        with self._lock:
            hit = self._url_cache.get(key)
            if hit and now - hit[0] < 60:
                return hit[1]
        url = self.api.download_url(ctx.docid)
        with self._lock:
            if len(self._url_cache) >= 8192:
                self._url_cache.clear()
            self._url_cache[key] = (now, url)
        return url

    def _remote_range(self, ctx: Ctx, offset: int, length: int, *, timeout=120) -> bytes:
        return read_remote_range(self._downloads, self._download_url(ctx), offset, length, timeout=timeout)

    def _ensure_cached(self, ctx: Ctx) -> Path:
        if ctx.local_path and os.path.exists(ctx.local_path):
            return Path(ctx.local_path)
        final = self._cache_file(ctx)
        lock = self._download_locks[hash(ctx.docid) % len(self._download_locks)]
        with lock:
            try:
                if final.stat().st_size == ctx.size:
                    return final
            except FileNotFoundError:
                pass
            url = self._download_url(ctx)
            logging.info("downloading %s (%s bytes, encrypted=%s)", ctx.path, ctx.size, ctx.ciphertext)
            tmp = final.with_suffix(".part")
            plain_tmp = final.with_suffix(".plain.part")
            try:
                with self._downloads.stream("GET", url, timeout=120) as resp:
                    resp.raise_for_status()
                    with tmp.open("wb") as fh:
                        for chunk in resp.iter_bytes(1 << 20):
                            fh.write(chunk)
                if tmp.stat().st_size != (ctx.remote_size or ctx.size):
                    raise NTStatusAccessDenied()
                if ctx.cipher_match:
                    pc.decrypt_file_using_header(tmp, plain_tmp, ctx.cipher_match.header)
                    os.replace(plain_tmp, final)
                else:
                    os.replace(tmp, final)
            finally:
                tmp.unlink(missing_ok=True)
                plain_tmp.unlink(missing_ok=True)
        return final

    def _prepare_write(self, ctx: Ctx) -> Ctx:
        if ctx.is_dir or ctx.local_path:
            return ctx
        if not ctx.protection_known or (ctx.ciphertext and (not ctx.cipher_match or ctx.cipher_match.master_key is None)):
            raise NTStatusMediaWriteProtected()
        ctx.temp = True
        ctx.orig_rev = ctx.rev
        if ctx.is_new:
            ctx.local_path = self._new_temp()
            ctx.dirty = True
            return ctx
        src = self._ensure_cached(ctx)
        dst = self._new_temp()
        shutil.copyfile(src, dst)
        ctx.local_path = dst
        ctx.dirty = False
        return ctx

    def _share_password_for_write(self, ctx: Ctx, key: Key) -> str:
        match = ctx.cipher_match
        if match is None or not match.header.has_share:
            return ""
        if ctx.share_password is None:
            prefix = self._remote_range(ctx, 0, pc.HEADER_SIZE, timeout=10)
            generated = file_share_password(key.encryption_key, ctx.docid)
            secrets = (saved.export_text() for saved in self.keys.snapshot().keys)
            ctx.share_password = matching_share_password(prefix, (generated, *secrets))
            if ctx.share_password is None:
                logging.warning("could not preserve the share slot of %s: its key is not saved", ctx.path)
                raise NTStatusMediaWriteProtected()
        return ctx.share_password

    def _upload(self, ctx: Ctx) -> None:
        with self._uploads:
            self._pending_uploads += 1
        try:
            self._upload_file(ctx)
        finally:
            with self._uploads:
                self._pending_uploads -= 1
                self._uploads.notify_all()

    def wait_for_uploads(self) -> None:
        with self._uploads:
            self._uploads.wait_for(lambda: self._pending_uploads == 0)

    def _upload_file(self, ctx: Ctx) -> None:
        key = ctx.upload_key
        if ctx.cipher_match and ctx.cipher_match.owns_header:
            key = ctx.cipher_match.key
        if ctx.ciphertext and (not ctx.cipher_match or not ctx.cipher_match.owns_header):
            raise NTStatusMediaWriteProtected()
        upload_path = ctx.local_path
        cipher_path = None
        new_match = None
        try:
            if key is not None:
                master = key.encryption_key
                cipher_path = self._new_temp()
                password = self._share_password_for_write(ctx, key)
                header = encrypt_unless_ciphertext(ctx.local_path, cipher_path, master,
                                                   share_password=password, share_name=ctx.display_name or "")
                if header is not None:
                    upload_path = cipher_path
                    new_match = CipherMatch(header, key, owns_header=True)
            remote_size = os.path.getsize(upload_path)
            with open(upload_path, "rb") as handle:
                prefix = handle.read(pc.HEADER_SIZE)
            ciphertext = pc.is_ciphertext(prefix, remote_size)
            if ciphertext and new_match is None:
                new_match = match_saved_keys(prefix, remote_size, self.keys.snapshot())
            parent, _, original_name = ctx.path.rpartition("/")
            name = original_name
            if ciphertext:
                if upload_path == cipher_path and not ctx.ciphertext:
                    name = encrypted_name(original_name)
                else:
                    name = ciphertext_name(original_name)
            if ctx.is_new:
                parent_docid = ctx.parent_docid
                if not parent_docid:
                    parent = self._resolve(ctx.parent_win or "\\")
                    parent_docid = parent.docid
                docid, rev = self.api.upload(upload_path, parent_docid, name)
            else:
                with cloud_write_lock(ctx.docid):
                    current = self.api.resolve(ctx.path)
                    if current.get("docid") != ctx.docid or (current.get("rev") or "") != ctx.orig_rev:
                        raise NTStatusError(NTSTATUS.STATUS_SHARING_VIOLATION)
                    item = CloudItem.from_metadata(ctx.path, original_name, current)
                    updated = upload_named_revision(self.api, item, Path(upload_path), name)
                    docid, rev = updated.docid, updated.rev
        finally:
            if cipher_path:
                try:
                    os.remove(cipher_path)
                except OSError:
                    pass
        if ctx.local_path and os.path.exists(ctx.local_path):
            ctx.size = os.path.getsize(ctx.local_path)
        ctx.path = f"{parent}/{name}"
        ctx.docid = docid
        ctx.rev = rev
        ctx.orig_rev = rev
        ctx.remote_size = remote_size
        ctx.ciphertext = ciphertext
        ctx.cipher_match = new_match
        ctx.is_new = False
        ctx.dirty = False
        ctx.modified = int(time.time() * 1_000_000)
        self._invalidate()

    # ---------- winfsp operations ----------

    def get_volume_info(self) -> dict:
        now = time.time()
        cached = getattr(self, "_quota_cache", None)
        if not cached or now - cached[0] > 60:
            try:
                data = self.api.quota()
            except Exception:
                data = {}
            cached = (now, data)
            self._quota_cache = cached
        data = cached[1]
        total = int(data.get("allocated") or 0)
        used = int(data.get("used") or 0)
        if total > 0:
            logging.info("get_volume_info: total=%s used=%s free=%s", total, used, max(total - used, 0))
            return {
                "total_size": total,
                "free_size": max(total - used, 0),
                "volume_label": "AnyShare (Pansh)",
            }
        logging.warning("get_volume_info: no quota data=%r", data)
        return {"total_size": 0, "free_size": 0, "volume_label": "AnyShare (Pansh)"}

    def get_security_by_name(self, file_name):
        ctx = self._resolve(file_name)
        return ctx.attributes(), DEFAULT_SD.handle, DEFAULT_SD.size

    def get_security(self, file_context):
        return DEFAULT_SD

    def set_security(self, *args, **kwargs):
        return None

    def open(self, file_name, create_options, granted_access):
        ctx = copy(self._resolve(file_name))
        if not ctx.is_dir and granted_access & WRITE_ACCESS:
            self._prepare_write(ctx)
        return ctx

    def create(self, file_name, create_options, granted_access, file_attributes, security_descriptor, allocation_size):
        try:
            existing = self._resolve(file_name)
            return self._prepare_write(copy(existing))
        except NTStatusObjectNameNotFound:
            pass
        parent_win, name = self._split_win(file_name)
        parent = self._resolve(parent_win)
        if not parent.is_dir:
            raise NTStatusNotADirectory()
        if create_options & FILE_DIRECTORY_FILE:
            docid = self.api.create_dir(parent.docid, name)
            ctx = Ctx(f"{parent.path}/{name}", docid, True, 0, 0, display_name=name)
            self._invalidate()
            return ctx
        ctx = Ctx(f"{parent.path}/{name}", "", False, 0, 0, display_name=name, parent_docid=parent.docid)
        self._set_upload_key(ctx)
        ctx.local_path = self._new_temp()
        ctx.temp = True
        ctx.dirty = True
        ctx.is_new = True
        ctx.parent_win = parent_win
        self._invalidate()
        return ctx

    def _set_upload_key(self, ctx: Ctx) -> None:
        settings = self.keys.snapshot()
        if settings.encrypt_uploads:
            key = settings.upload_key
            if key is None:
                raise NTStatusAccessDenied()
            ctx.upload_key = key

    def close(self, file_context):
        if not file_context.dirty:
            self._discard(file_context)

    def get_file_info(self, file_context):
        ctx = file_context
        info = ctx.info()
        if ctx.local_path and os.path.exists(ctx.local_path):
            size = os.path.getsize(ctx.local_path)
            info["file_size"] = size
            info["allocation_size"] = round_up(size)
            now = filetime_now()
            info["last_write_time"] = now
            info["change_time"] = now
        return info

    def get_dir_info_by_name(self, file_context, file_name):
        parent = file_context
        for child in self._children(parent):
            if (child.display_name or child.path.rsplit("/", 1)[-1]) == file_name:
                return {"file_name": file_name, **child.info()}
        rel = parent.path[len(self._home):].strip("/")
        win_parent = "\\" + rel.replace("/", "\\") if rel else "\\"
        win_path = win_parent.rstrip("\\") + "\\" + file_name
        ctx = self._resolve(win_path)
        return {"file_name": file_name, **ctx.info()}

    def read_directory(self, file_context, marker):
        ctx = file_context
        if not ctx.is_dir:
            raise NTStatusNotADirectory()
        entries = []
        if ctx.path != self._home:
            info = ctx.info()
            entries.append({"file_name": ".", **info})
            entries.append({"file_name": "..", **info})
        for child in self._children(ctx):
            name = child.display_name or child.path.rsplit("/", 1)[-1]
            entries.append({"file_name": name, **child.info()})
        entries.sort(key=lambda e: e["file_name"])
        return entries if not marker else [entry for entry in entries if entry["file_name"] > marker]

    def _read_encrypted_range(self, ctx: Ctx, offset: int, length: int) -> bytes:
        header = ctx.cipher_match.header
        first, last, cstart, cend = pc.plaintext_range_for_chunks(header, offset, length)
        if last < first:
            raise NTStatusEndOfFile()
        blob = self._remote_range(ctx, cstart, cend - cstart)
        if len(blob) != cend - cstart:
            raise NTStatusAccessDenied()
        try:
            return pc.decrypt_chunks_slice(header, blob, first, last, offset, length)
        except pc.CryptError:
            logging.exception("decrypt range failed: %s", ctx.path)
            raise NTStatusAccessDenied()

    def read(self, file_context, offset, length):
        ctx = file_context
        if ctx.is_dir:
            raise NTStatusNotADirectory()
        if ctx.is_new and not ctx.local_path:
            raise NTStatusEndOfFile()
        if ctx.local_path and os.path.exists(ctx.local_path):
            path = Path(ctx.local_path)
            size = path.stat().st_size
        elif ctx.cipher_match:
            if length <= 0 or offset >= ctx.size:
                raise NTStatusEndOfFile()
            if ctx.size > RANGE_THRESHOLD:
                return self._read_encrypted_range(ctx, offset, length)
            path = self._ensure_cached(ctx)
            size = ctx.size
        elif ctx.size > RANGE_THRESHOLD:
            if length <= 0 or offset >= ctx.size:
                raise NTStatusEndOfFile()
            return self._remote_range(ctx, offset, min(length, ctx.size - offset))
        else:
            path = self._ensure_cached(ctx)
            size = ctx.size
        if offset >= size:
            raise NTStatusEndOfFile()
        with open(path, "rb") as fh:
            fh.seek(offset)
            return fh.read(length)

    def write(self, file_context, buffer, offset, write_to_end_of_file, constrained_io):
        ctx = file_context
        if ctx.is_dir:
            raise NTStatusNotADirectory()
        if not ctx.local_path:
            self._prepare_write(ctx)
        if write_to_end_of_file:
            offset = os.path.getsize(ctx.local_path) if os.path.exists(ctx.local_path) else 0
        if constrained_io and offset >= ctx.size:
            return 0
        mode = "r+b" if os.path.exists(ctx.local_path) else "wb"
        with open(ctx.local_path, mode) as fh:
            fh.seek(offset)
            fh.write(buffer)
        ctx.size = os.path.getsize(ctx.local_path)
        ctx.dirty = True
        return len(buffer)

    def flush(self, file_context):
        if file_context.dirty and not file_context.is_dir:
            self._upload(file_context)

    def cleanup(self, file_context, file_name, flags):
        ctx = file_context
        if flags & FSP_CLEANUP_DELETE:
            try:
                if ctx.is_dir:
                    if ctx.docid:
                        self.api.delete_dir(ctx.docid)
                elif ctx.docid:
                    with cloud_write_lock(ctx.docid):
                        self.api.delete_file(ctx.docid)
            except Exception:
                logging.exception("delete failed: %s", ctx.path)
            self._discard(ctx)
            self._invalidate()
            return
        if ctx.dirty and not ctx.is_dir:
            try:
                self._upload(ctx)
            except Exception:
                logging.exception("upload failed: %s", ctx.path)
                notify_upload_failure(ctx.display_name or ctx.path, ctx.local_path)
                return
        self._discard(ctx)

    def overwrite(self, file_context, file_attributes, replace_file_attributes, allocation_size):
        ctx = self._prepare_write(file_context)
        if ctx.is_dir:
            raise NTStatusNotADirectory()
        if not ctx.ciphertext and not ctx.is_new:
            self._set_upload_key(ctx)
        with open(ctx.local_path, "wb"):
            pass
        ctx.size = 0
        ctx.dirty = True

    def set_file_size(self, file_context, new_size, set_allocation_size):
        ctx = self._prepare_write(file_context)
        if ctx.is_dir:
            raise NTStatusNotADirectory()
        if set_allocation_size and new_size >= ctx.size:
            return
        mode = "r+b" if os.path.exists(ctx.local_path) else "wb"
        with open(ctx.local_path, mode) as fh:
            fh.truncate(new_size)
        ctx.size = new_size
        ctx.dirty = True

    def set_basic_info(self, file_context, *args, **kwargs):
        return self.get_file_info(file_context)

    def rename(self, file_context, file_name, new_file_name, replace_if_exists):
        ctx = file_context
        if ctx.dirty and not ctx.is_dir:
            self._upload(ctx)
        if not ctx.docid:
            raise NTStatusObjectNameNotFound()
        old_parent, view_name = self._split_win(file_name)
        new_parent, new_name = self._split_win(new_file_name)
        old_name = ctx.path.rsplit("/", 1)[-1]
        if ctx.ciphertext:
            if new_name == view_name:
                new_name = ciphertext_name(old_name)
            elif ctx.cipher_match is None:
                new_name = ciphertext_name(new_name)
            else:
                new_name = encrypted_name(new_name)
        dest_path = ctx.path.rpartition("/")[0]
        with cloud_write_lock(ctx.docid):
            if new_parent.casefold() != old_parent.casefold():
                dest = self._resolve(new_parent)
                ctx.docid = self.api.move(ctx.docid, dest.docid, is_dir=ctx.is_dir)
                dest_path = dest.path
                ctx.path = f"{dest_path}/{old_name}"
            if new_name != old_name:
                self.api.rename(ctx.docid, new_name, is_dir=ctx.is_dir)
            ctx.path = f"{dest_path}/{new_name}"
        ctx.display_name = strip_locked_suffix(new_name) if ctx.ciphertext and ctx.cipher_match else new_name
        self._invalidate()

    def can_delete(self, file_context, file_name):
        return None


def main() -> int:
    ensure_dirs()
    logging.basicConfig(
        filename=str(LOG_DIR / "fs.log"),
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        force=True,
    )
    ops = None
    fs = None
    started = False
    stop_handle = None
    marker = None
    try:
        ops = PanshFS()
        fs = FileSystem(
            MOUNTPOINT,
            ops,
            read_only_volume=0,
            sector_size=512,
            sectors_per_allocation_unit=1,
            volume_creation_time=filetime_now(),
            volume_serial_number=0,
            file_info_timeout=1000,
            case_sensitive_search=1,
            case_preserved_names=1,
            unicode_on_disk=1,
            persistent_acls=1,
            um_file_context_is_user_context2=1,
            file_system_name="AnyShare (Pansh)",
            reject_irp_prior_to_transact0=0,
        )
        stop_handle = create_stop_event()
        if not stop_handle:
            raise OSError("could not create the WinFsp stop event")
        fs.start()
        started = True
        marker = mount_marker()
        logging.info("mounted %s (read/write)", MOUNTPOINT)
        while not wait_stop(stop_handle, 1000):
            pass
        return 0
    except KeyboardInterrupt:
        return 0
    except AuthRequiredError:
        logging.error("authentication required; open the login dialog")
        return 2
    except Exception:
        logging.exception("filesystem failed to start")
        return 1
    finally:
        try:
            if started:
                ops.wait_for_uploads()
                fs.stop()
                logging.info("unmounted")
        finally:
            close_stop_event(marker)
            close_stop_event(stop_handle)
            if ops is not None:
                ops.close_resources()


if __name__ == "__main__":
    raise SystemExit(main())
