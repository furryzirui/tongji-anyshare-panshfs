"""WinFsp drive backed by Tongji AnyShare via the Pansh API.

Mounts as P: and exposes the cloud home. Reads download on demand into a local
cache; writes are buffered to a temp file and uploaded when the handle closes
(single request under 5 GiB, multipart above).
"""
import hashlib
import json
import logging
import os
import shutil
import threading
import time
import uuid
from pathlib import Path, PureWindowsPath

import httpx
from winfspy import (
    BaseFileSystemOperations,
    FileSystem,
    FILE_ATTRIBUTE,
    NTStatusAccessDenied,
    NTStatusEndOfFile,
    NTStatusMediaWriteProtected,
    NTStatusNotADirectory,
    NTStatusObjectNameNotFound,
)
from winfspy.plumbing.security_descriptor import SecurityDescriptor
from winfspy.plumbing.win32_filetime import filetime_now

from pansh_api import AuthRequiredError, PanshAPI
import pansh_crypt as pc
import pansh_vault as pv
from pansh_paths import (
    CACHE_DIR,
    DATA_DIR,
    LOG_DIR,
    MOUNT,
    TMP_DIR,
    close_stop_event,
    create_stop_event,
    ensure_dirs,
    wait_stop,
)

CACHE = CACHE_DIR
TMP = TMP_DIR
MOUNTPOINT = MOUNT
RANGE_THRESHOLD = 64 * 1024 * 1024  # above this, serve reads with HTTP Range
DEFAULT_SD = SecurityDescriptor.from_string("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)")
EPOCH_1601 = 11644473600
WRITE_ACCESS = 0x2 | 0x4 | 0x10 | 0x100 | 0x40000000  # data/EA/attrs/generic write; DELETE handled in cleanup
FILE_DIRECTORY_FILE = 0x1
FSP_CLEANUP_DELETE = 0x01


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
                 *, display_name: str | None = None, encrypted: bool = False,
                 remote_size: int = 0, parent_docid: str = "", crypt_error: str = ""):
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
        self.name: str | None = None
        self.orig_rev = ""
        self.display_name = display_name
        self.encrypted = encrypted
        self.remote_size = remote_size or size
        self.parent_docid = parent_docid
        self.crypt_error = crypt_error

    def info(self) -> dict:
        ft = modified_to_filetime(self.modified)
        attrs = FILE_ATTRIBUTE.FILE_ATTRIBUTE_DIRECTORY if self.is_dir else FILE_ATTRIBUTE.FILE_ATTRIBUTE_ARCHIVE
        return {
            "file_attributes": attrs,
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
        self._home = self.api.home
        self._lock = threading.RLock()
        self._download_locks: dict[str, threading.Lock] = {}
        self._url_cache: dict[str, tuple[float, str]] = {}
        self._path_cache: dict[str, tuple[float, Ctx | None]] = {}
        self._list_cache: dict[str, tuple[float, list[Ctx]]] = {}
        self._vault_lock = threading.RLock()
        self._vault_config: pc.VaultConfig | None = None
        self._vault: pc.Vault | None = None
        self._vault_checked = 0.0
        self._header_cache: dict[tuple, pc.FileHeader] = {}

    # ---------- helpers ----------

    def _vault_dir(self) -> str:
        return pv.VAULT_DIR_NAME

    def _is_vault_remote(self, remote: str) -> bool:
        if remote == self._home:
            return False
        rel = remote[len(self._home):].strip("/") if remote.startswith(self._home) else remote.strip("/")
        if not rel:
            return False
        return rel.split("/", 1)[0].lower() == self._vault_dir().lower()

    def _in_vault(self, win_path: str) -> bool:
        rel = win_path.replace("\\", "/").strip("/")
        if not rel:
            return False
        parts = [p for p in rel.split("/") if p]
        return len(parts) > 1 and parts[0].lower() == self._vault_dir().lower()

    def _is_vault_root_remote(self, remote: str) -> bool:
        return remote.rstrip("/").lower() == f"{self._home}/{self._vault_dir()}".rstrip("/").lower()

    def _refresh_vault(self, force: bool = False) -> pc.Vault | None:
        """Load the vault config (and try DPAPI auto-unlock). Returns Vault or None."""
        now = time.time()
        with self._vault_lock:
            if not force and self._vault_checked and now - self._vault_checked < 3:
                return self._vault
            try:
                config = pv.load_config(self.api)
            except Exception:
                logging.exception("vault config load failed")
                config = self._vault_config
            self._vault_checked = now
            if config is None:
                self._vault_config = None
                self._vault = None
                return None
            self._vault_config = config
            if self._vault is not None and self._vault.config.vault_id == config.vault_id \
                    and self._vault.config.to_bytes() == config.to_bytes():
                return self._vault
            self._vault = pc.load_dpapi_cache(config, DATA_DIR)
            return self._vault

    def _vault_for(self) -> pc.Vault:
        vault = self._refresh_vault()
        if self._vault_config is None:
            raise NTStatusObjectNameNotFound()
        if vault is None:
            raise NTStatusAccessDenied()
        return vault

    def _vault_header(self, ctx: Ctx) -> pc.FileHeader:
        vault = self._vault_for()
        key = (ctx.docid, ctx.rev, ctx.remote_size)
        with self._lock:
            hit = self._header_cache.get(key)
        if hit is not None:
            return hit
        url = self._download_url(ctx)
        resp = httpx.get(
            url,
            headers={"Range": f"bytes=0-{pc.HEADER_SIZE - 1}"},
            verify=False,
            timeout=60,
            follow_redirects=True,
        )
        if resp.status_code == 206:
            data = resp.content
        elif resp.status_code == 200:
            data = resp.content[:pc.HEADER_SIZE]
        else:
            resp.raise_for_status()
            raise NTStatusAccessDenied()
        header = vault.parse_header(data)
        with self._lock:
            if len(self._header_cache) > 512:
                self._header_cache.clear()
            self._header_cache[key] = header
        return header

    def _server_name(self, name: str, *, in_vault: bool) -> str:
        if not in_vault or self._vault_config is None:
            return name
        return self._vault_for().encrypt_name(name)

    def _display_name(self, server_name: str, *, in_vault: bool) -> str:
        if not in_vault or self._vault_config is None:
            return server_name
        vault = self._vault_for()
        try:
            return vault.decrypt_name(server_name)
        except pc.CryptError:
            logging.warning("cannot decrypt vault name %r", server_name)
            return server_name

    def _remote_path(self, win_path: str) -> str:
        rel = win_path.replace("\\", "/").strip("/")
        if not rel:
            return self._home
        parts = [p for p in rel.split("/") if p]
        if parts and parts[0].lower() == self._vault_dir().lower():
            vault = self._refresh_vault()
            if self._vault_config is None:
                # Vault folder exists but was never initialized: stay plaintext.
                return f"{self._home}/{rel}"
            if vault is None:
                raise NTStatusAccessDenied()
            if len(parts) == 1:
                return f"{self._home}/{self._vault_dir()}"
            enc = [self._vault_dir()] + [vault.encrypt_name(p) for p in parts[1:]]
            return f"{self._home}/" + "/".join(enc)
        return f"{self._home}/{rel}"

    @staticmethod
    def _split_win(win_path: str) -> tuple[str, str]:
        pure = PureWindowsPath(win_path)
        parent = str(pure.parent)
        if parent in (".", ""):
            parent = "\\"
        return parent, pure.name

    def _split_remote(self, remote: str) -> tuple[str, str]:
        rel = remote[len(self._home):].strip("/")
        parts = [p for p in rel.split("/") if p]
        name = parts[-1] if parts else ""
        parent_rel = "/".join(parts[:-1])
        parent_win = "\\" + parent_rel.replace("/", "\\") if parent_rel else "\\"
        return parent_win, name

    def _invalidate(self) -> None:
        with self._lock:
            self._path_cache.clear()
            self._list_cache.clear()
            self._url_cache.clear()

    def _resolve(self, win_path: str) -> Ctx:
        remote = self._remote_path(win_path)
        now = time.time()
        with self._lock:
            hit = self._path_cache.get(remote)
            if hit and now - hit[0] < 30:
                if hit[1] is None:
                    raise NTStatusObjectNameNotFound()
                return hit[1]
        try:
            data = self.api.resolve(remote)
        except FileNotFoundError:
            with self._lock:
                self._path_cache[remote] = (now, None)
            raise NTStatusObjectNameNotFound()
        size = data.get("size", 0)
        is_dir = size == -1
        server_size = 0 if is_dir else int(size or 0)
        encrypted = (not is_dir) and self._in_vault(win_path) and self._vault_config is not None
        psize = server_size
        crypt_error = ""
        if encrypted:
            try:
                psize = pc.plaintext_size_from_cipher(server_size)
            except pc.CryptError:
                psize = server_size
                crypt_error = "corrupt"
        ctx = Ctx(
            path=remote,
            docid=data["docid"],
            is_dir=is_dir,
            size=psize,
            modified=data.get("modified", 0),
            rev=data.get("rev", ""),
            display_name=PureWindowsPath(win_path).name or None,
            encrypted=encrypted,
            remote_size=server_size,
            crypt_error=crypt_error,
        )
        with self._lock:
            self._path_cache[remote] = (now, ctx)
        return ctx

    def _children(self, ctx: Ctx) -> list[Ctx]:
        now = time.time()
        with self._lock:
            hit = self._list_cache.get(ctx.docid)
            if hit and now - hit[0] < 15:
                return hit[1]
        data = self.api.list_dir(ctx.docid)
        in_vault_tree = self._is_vault_remote(ctx.path) and self._vault_config is not None
        vault = self._vault_for() if in_vault_tree else None
        is_root = self._is_vault_root_remote(ctx.path)
        items: list[Ctx] = []
        for item in data.get("dirs", []):
            server_name = item.get("name", "")
            if in_vault_tree and (server_name == pc.SHARE_MANIFEST or (is_root and server_name == pc.VAULT_FILE)):
                continue
            display = server_name
            crypt_error = ""
            if vault is not None:
                try:
                    display = vault.decrypt_name(server_name)
                except pc.CryptError:
                    crypt_error = "name"
            items.append(Ctx(
                f"{ctx.path}/{server_name}", item["docid"], True, 0, item.get("modified", 0),
                display_name=display, crypt_error=crypt_error,
            ))
        for item in data.get("files", []):
            server_name = item.get("name", "")
            if in_vault_tree and (server_name == pc.SHARE_MANIFEST or (is_root and server_name == pc.VAULT_FILE)):
                continue
            server_size = int(item.get("size", 0) or 0)
            display = server_name
            crypt_error = ""
            encrypted = False
            psize = server_size
            if vault is not None:
                encrypted = True
                try:
                    display = vault.decrypt_name(server_name)
                except pc.CryptError:
                    crypt_error = "name"
                try:
                    psize = pc.plaintext_size_from_cipher(server_size)
                except pc.CryptError:
                    psize = server_size
                    crypt_error = crypt_error or "corrupt"
            items.append(Ctx(
                f"{ctx.path}/{server_name}", item["docid"], False, psize, item.get("modified", 0),
                display_name=display, encrypted=encrypted, remote_size=server_size,
                crypt_error=crypt_error,
            ))
        with self._lock:
            self._list_cache[ctx.docid] = (now, items)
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
            f"{ctx.docid}|{ctx.rev}|{ctx.remote_size or ctx.size}|{ctx.modified}".encode()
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
            self._url_cache[key] = (now, url)
        return url

    def _ensure_cached(self, ctx: Ctx) -> Path:
        if ctx.local_path and os.path.exists(ctx.local_path):
            return Path(ctx.local_path)
        final = self._cache_file(ctx)
        if final.exists() and final.stat().st_size == ctx.size:
            return final
        with self._lock:
            lock = self._download_locks.setdefault(ctx.docid, threading.Lock())
        with lock:
            if final.exists() and final.stat().st_size == ctx.size:
                return final
            if ctx.encrypted and ctx.crypt_error:
                raise NTStatusAccessDenied()
            url = self._download_url(ctx)
            logging.info("downloading %s (%s bytes, encrypted=%s)", ctx.path, ctx.size, ctx.encrypted)
            tmp = final.with_suffix(".part")
            with httpx.stream("GET", url, verify=False, timeout=None, follow_redirects=True) as resp:
                resp.raise_for_status()
                with open(tmp, "wb") as fh:
                    for chunk in resp.iter_bytes(1 << 20):
                        fh.write(chunk)
            if ctx.encrypted:
                vault = self._vault_for()
                plain_tmp = final.with_suffix(".plain.part")
                try:
                    plain_size = vault.decrypt_file(tmp, plain_tmp)
                except Exception:
                    try:
                        os.remove(plain_tmp)
                    except OSError:
                        pass
                    raise
                if plain_size != ctx.size:
                    try:
                        os.remove(plain_tmp)
                    except OSError:
                        pass
                    raise NTStatusAccessDenied()
                os.replace(plain_tmp, final)
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            else:
                os.replace(tmp, final)
        return final

    def _prepare_write(self, ctx: Ctx) -> Ctx:
        if ctx.is_dir or ctx.local_path:
            return ctx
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

    def _upload(self, ctx: Ctx) -> None:
        encrypt = bool(ctx.encrypted and self._vault_config is not None)
        upload_path = ctx.local_path
        cipher_path = None
        try:
            if encrypt:
                vault = self._vault_for()
                cipher_path = self._new_temp()
                _, cipher_size = vault.encrypt_file(ctx.local_path, cipher_path)
                upload_path = cipher_path
                ctx.remote_size = cipher_size
            if ctx.is_new:
                parent_docid = ctx.parent_docid
                if not parent_docid:
                    parent = self._resolve(ctx.parent_win or "\\")
                    parent_docid = parent.docid
                docid, rev = self.api.upload(upload_path, parent_docid, ctx.name)
            else:
                docid, rev = self.api.upload(
                    upload_path, None, None, existing_docid=ctx.docid, rev=ctx.orig_rev
                )
        finally:
            if cipher_path:
                try:
                    os.remove(cipher_path)
                except OSError:
                    pass
        if ctx.local_path and os.path.exists(ctx.local_path):
            ctx.size = os.path.getsize(ctx.local_path)
        ctx.docid = docid
        ctx.rev = rev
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
        attrs = FILE_ATTRIBUTE.FILE_ATTRIBUTE_DIRECTORY if ctx.is_dir else FILE_ATTRIBUTE.FILE_ATTRIBUTE_ARCHIVE
        return attrs, DEFAULT_SD.handle, DEFAULT_SD.size

    def get_security(self, file_context):
        return DEFAULT_SD

    def set_security(self, *args, **kwargs):
        return None

    def open(self, file_name, create_options, granted_access):
        ctx = self._resolve(file_name)
        if not ctx.is_dir and granted_access & WRITE_ACCESS:
            self._prepare_write(ctx)
        return ctx

    def create(self, file_name, create_options, granted_access, file_attributes, security_descriptor, allocation_size):
        try:
            existing = self._resolve(file_name)
            return self._prepare_write(existing)
        except NTStatusObjectNameNotFound:
            pass
        parent_win, name = self._split_win(file_name)
        parent = self._resolve(parent_win)
        if not parent.is_dir:
            raise NTStatusNotADirectory()
        in_vault = self._in_vault(file_name) and self._vault_config is not None
        server_name = self._server_name(name, in_vault=in_vault)
        if create_options & FILE_DIRECTORY_FILE:
            docid = self.api.create_dir(parent.docid, server_name)
            ctx = Ctx(f"{parent.path}/{server_name}", docid, True, 0, 0, display_name=name)
            self._invalidate()
            return ctx
        ctx = Ctx(f"{parent.path}/{server_name}", "", False, 0, 0, display_name=name,
                  encrypted=in_vault, remote_size=0)
        ctx.local_path = self._new_temp()
        ctx.temp = True
        ctx.dirty = True
        ctx.is_new = True
        ctx.parent_win = parent_win
        ctx.name = server_name
        ctx.parent_docid = parent.docid
        self._invalidate()
        return ctx

    def close(self, file_context):
        pass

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
        if marker is None:
            return entries
        for i, entry in enumerate(entries):
            if entry["file_name"] == marker:
                return entries[i + 1:]
        return []

    def _read_encrypted_range(self, ctx: Ctx, offset: int, length: int) -> bytes:
        header = self._vault_header(ctx)
        first, last, cstart, cend = pc.plaintext_range_for_chunks(header, offset, length)
        if last < first:
            raise NTStatusEndOfFile()
        url = self._download_url(ctx)
        resp = httpx.get(
            url,
            headers={"Range": f"bytes={cstart}-{cend - 1}"},
            verify=False,
            timeout=120,
            follow_redirects=True,
        )
        if resp.status_code == 206:
            blob = resp.content
        elif resp.status_code == 200:
            blob = resp.content[cstart:cend]
        else:
            resp.raise_for_status()
            raise NTStatusEndOfFile()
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
        elif ctx.encrypted:
            if ctx.crypt_error:
                raise NTStatusAccessDenied()
            if length <= 0 or offset >= ctx.size:
                raise NTStatusEndOfFile()
            if ctx.size > RANGE_THRESHOLD:
                return self._read_encrypted_range(ctx, offset, length)
            path = self._ensure_cached(ctx)
            size = ctx.size
        elif ctx.size > RANGE_THRESHOLD:
            if length <= 0 or offset >= ctx.size:
                raise NTStatusEndOfFile()
            end = min(offset + length, ctx.size) - 1
            url = self._download_url(ctx)
            resp = httpx.get(
                url,
                headers={"Range": f"bytes={offset}-{end}"},
                verify=False,
                timeout=120,
                follow_redirects=True,
            )
            if resp.status_code == 206:
                return resp.content
            if resp.status_code == 200:
                return resp.content[offset:offset + length]
            resp.raise_for_status()
            raise NTStatusEndOfFile()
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
        pass

    def cleanup(self, file_context, file_name, flags):
        ctx = file_context
        if flags & FSP_CLEANUP_DELETE:
            if ctx.is_dir and self._is_vault_root_remote(ctx.path):
                raise NTStatusAccessDenied()
            if ctx.path.rstrip("/").lower().endswith("/" + pc.VAULT_FILE.lower()) or \
                    ctx.path.rstrip("/").lower().endswith("/" + pc.SHARE_MANIFEST.lower()):
                raise NTStatusAccessDenied()
            try:
                if ctx.is_dir:
                    if ctx.docid:
                        self.api.delete_dir(ctx.docid)
                elif ctx.docid:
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
                raise
        if ctx.local_path and ctx.temp:
            try:
                os.remove(ctx.local_path)
            except OSError:
                pass
            ctx.local_path = None

    def overwrite(self, file_context, file_attributes, replace_file_attributes, allocation_size):
        ctx = self._prepare_write(file_context)
        if ctx.is_dir:
            raise NTStatusNotADirectory()
        with open(ctx.local_path, "wb"):
            pass
        ctx.size = 0
        ctx.dirty = True

    def set_file_size(self, file_context, new_size, set_allocation_size):
        ctx = self._prepare_write(file_context)
        if ctx.is_dir:
            raise NTStatusNotADirectory()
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
        if self._is_vault_root_remote(ctx.path) or \
                ctx.path.rstrip("/").lower().endswith("/" + pc.VAULT_FILE.lower()) or \
                ctx.path.rstrip("/").lower().endswith("/" + pc.SHARE_MANIFEST.lower()):
            raise NTStatusAccessDenied()
        old_parent, old_name = self._split_win(file_name)
        new_parent, new_name = self._split_win(new_file_name)
        old_in_vault = self._in_vault(file_name) and self._vault_config is not None
        new_in_vault = self._in_vault(new_file_name) and self._vault_config is not None
        if old_in_vault != new_in_vault:
            raise NTStatusAccessDenied()
        vault = self._vault_for() if new_in_vault else None

        def server_name(n: str) -> str:
            return vault.encrypt_name(n) if vault else n

        if new_parent.lower() == old_parent.lower():
            if new_name != old_name:
                self.api.rename(ctx.docid, server_name(new_name), is_dir=ctx.is_dir)
        else:
            dest = self._resolve(new_parent)
            self.api.move(ctx.docid, dest.docid, is_dir=ctx.is_dir)
            if new_name != old_name:
                self.api.rename(ctx.docid, server_name(new_name), is_dir=ctx.is_dir)
        if ctx.display_name is not None:
            ctx.display_name = new_name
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
        fs.start()
        logging.info("mounted %s (read/write)", MOUNTPOINT)
        stop_handle = create_stop_event()
        try:
            if stop_handle:
                while not wait_stop(stop_handle, 1000):
                    pass
            else:
                while True:
                    time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            close_stop_event(stop_handle)
            fs.stop()
            logging.info("unmounted")
        return 0
    except AuthRequiredError:
        logging.error("authentication required; open the login dialog")
        return 2
    except Exception:
        logging.exception("filesystem failed to start")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
