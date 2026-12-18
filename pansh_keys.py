"""Local key management shared by the mount and the Windows dialogs."""
import base64
import binascii
import re
import secrets
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from pansh_crypt import CryptError, dpapi_protect, dpapi_unprotect
from pansh_paths import DATA_DIR

MASTER = "master"
SHARE_PASSWORD = "share_password"
KEY_PREFIX = "PFSKEY1:"
SHARE_LINE = re.compile(r"^加密分享密码[：:][ \t]*([^\r\n]+)\r?$", re.MULTILINE)


@dataclass(frozen=True)
class Key:
    id: str
    name: str
    kind: str
    secret: bytes = field(repr=False)

    def export_text(self) -> str:
        if self.kind == SHARE_PASSWORD:
            return self.secret.decode("utf-8")
        return KEY_PREFIX + base64.urlsafe_b64encode(self.secret).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class KeyState:
    keys: tuple[Key, ...]
    upload_key_id: str | None
    encrypt_uploads: bool

    @property
    def upload_key(self) -> Key | None:
        return next((key for key in self.keys if key.id == self.upload_key_id and key.kind == MASTER), None)


class KeyStore:
    def __init__(self, data_dir: Path = DATA_DIR):
        data_dir = Path(data_dir)
        data_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(data_dir / "keys.sqlite3", timeout=5, check_same_thread=False)
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS keys (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                secret BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS upload_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                key_id TEXT,
                enabled INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO upload_settings VALUES (1, NULL, 0);
        """)
        self._cached: KeyState | None = None
        self._data_version = 0

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _read_keys(self) -> tuple[Key, ...]:
        rows = self._db.execute("SELECT id, name, kind, secret FROM keys ORDER BY rowid")
        return tuple(Key(id_, name, kind, dpapi_unprotect(blob)) for id_, name, kind, blob in rows)

    def snapshot(self) -> KeyState:
        with self._lock:
            version, = self._db.execute("PRAGMA data_version").fetchone()
            if self._cached is None or version != self._data_version:
                with self._db:
                    self._db.execute("BEGIN")
                    keys = self._read_keys()
                    key_id, enabled = self._db.execute(
                        "SELECT key_id, enabled FROM upload_settings WHERE id = 1"
                    ).fetchone()
                self._cached = KeyState(keys, key_id, bool(enabled))
                self._data_version = version
            return self._cached

    def generate(self, name: str) -> Key:
        return self._add(name, MASTER, secrets.token_bytes(32))

    def import_key(self, name: str, text: str) -> Key:
        text = text.strip()
        if not text.startswith(KEY_PREFIX):
            raise CryptError("PanshFS 密钥应以 PFSKEY1: 开头")
        value = text.removeprefix(KEY_PREFIX)
        try:
            secret = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        except (ValueError, binascii.Error) as exc:
            raise CryptError("密钥格式无效") from exc
        if len(secret) != 32:
            raise CryptError("密钥长度无效")
        return self._add(name, MASTER, secret)

    def import_share(self, name: str, text: str) -> Key:
        text = text.strip()
        match = SHARE_LINE.search(text)
        password = match[1].strip() if match else text
        if (not 8 <= len(password) <= 1024 or len(password.splitlines()) != 1
                or password.startswith(("https://", "http://", KEY_PREFIX))):
            raise CryptError("请输入加密分享密码，或粘贴包含「加密分享密码」的分享信息")
        return self._add(name, SHARE_PASSWORD, password.encode("utf-8"))

    def _add(self, name: str, kind: str, secret: bytes) -> Key:
        name = name.strip()
        if not 1 <= len(name) <= 80 or len(name.splitlines()) != 1:
            raise CryptError("密钥名称须为 1–80 个字符")
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            keys = self._read_keys()
            for key in keys:
                if key.kind == kind and secrets.compare_digest(key.secret, secret):
                    return key
            if any(key.name.casefold() == name.casefold() for key in keys):
                raise CryptError("已有同名密钥")
            key = Key(uuid.uuid4().hex, name, kind, secret)
            self._db.execute("INSERT INTO keys VALUES (?, ?, ?, ?)",
                             (key.id, key.name, key.kind, dpapi_protect(secret)))
            self._cached = None
            return key

    def remove(self, key_id: str) -> None:
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute("UPDATE upload_settings SET key_id = NULL, enabled = 0 WHERE key_id = ?", (key_id,))
            self._db.execute("DELETE FROM keys WHERE id = ?", (key_id,))
            self._cached = None

    def select_upload_key(self, key_id: str) -> None:
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            if not self._db.execute("SELECT 1 FROM keys WHERE id = ? AND kind = ?",
                                    (key_id, MASTER)).fetchone():
                raise CryptError("上传密钥已移除，请重新选择")
            self._db.execute("UPDATE upload_settings SET key_id = ? WHERE id = 1", (key_id,))
            self._cached = None

    def toggle_upload(self) -> bool:
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            key_id, enabled = self._db.execute(
                "SELECT key_id, enabled FROM upload_settings WHERE id = 1"
            ).fetchone()
            if not key_id:
                raise CryptError("请先在「加密设置」中选择上传密钥")
            self._db.execute("UPDATE upload_settings SET enabled = ? WHERE id = 1", (not enabled,))
            self._cached = None
            return not enabled
