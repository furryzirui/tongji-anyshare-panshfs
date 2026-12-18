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

from pansh_crypt import CryptError, EncryptionKey, dpapi_protect, dpapi_unprotect
from pansh_paths import DATA_DIR

MASTER = "master"
SHARE_PASSWORD = "share_password"
KEY_PREFIX = "PFSKEY1:"
SHARE_LINE = re.compile(r"^加密(?:分享密码|分享密钥|密钥)[：:][ \t]*([^\r\n]+)\r?$", re.MULTILINE)


def _native_text(secret: bytes) -> str:
    return KEY_PREFIX + base64.urlsafe_b64encode(secret).decode("ascii").rstrip("=")


def random_key_text() -> str:
    return _native_text(secrets.token_bytes(32))


def validate_key_text(text: str) -> None:
    if (not 8 <= len(text) <= 1024 or len(text.splitlines()) != 1 or "\x00" in text
            or text.lower().startswith(("https://", "http://"))):
        raise CryptError("请输入至少 8 个字符的密钥，或粘贴包含加密分享密钥的完整分享信息")


def decode_key_text(text: str) -> EncryptionKey:
    validate_key_text(text)
    if not text.startswith(KEY_PREFIX):
        return text
    value = text.removeprefix(KEY_PREFIX)
    try:
        secret = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error) as exc:
        raise CryptError("密钥格式无效") from exc
    if len(secret) != 32:
        raise CryptError("密钥长度无效")
    return secret


def normalize_key_text(text: str) -> str:
    value = decode_key_text(text)
    return _native_text(value) if isinstance(value, bytes) else value


@dataclass(frozen=True)
class Key:
    id: str
    name: str
    kind: str
    secret: bytes = field(repr=False)

    @property
    def encryption_key(self) -> EncryptionKey:
        return self.secret if self.kind == MASTER else self.secret.decode("utf-8")

    def export_text(self) -> str:
        return _native_text(self.secret) if self.kind == MASTER else self.secret.decode("utf-8")

    def preview(self) -> str:
        return preview_key_text(self.export_text())

    def label(self) -> str:
        return f"{self.name}  ·  {self.preview()}"


def preview_key_text(text: str) -> str:
    if text.startswith(KEY_PREFIX):
        data = text.removeprefix(KEY_PREFIX)
        return f"{KEY_PREFIX}{data[:4]}••••{data[-4:]}"
    visible = 1 if len(text) < 12 else 2
    return f"{text[:visible]}••••{text[-visible:]}"


@dataclass(frozen=True)
class KeyState:
    keys: tuple[Key, ...]
    upload_key_id: str | None
    encrypt_uploads: bool

    @property
    def upload_key(self) -> Key | None:
        return next((key for key in self.keys if key.id == self.upload_key_id), None)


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
        return self.add(name, random_key_text())

    def add(self, name: str, text: str) -> Key:
        return self.add_all(name, text)[0]

    def add_all(self, name: str, text: str) -> tuple[Key, ...]:
        text = text.strip()
        lines = SHARE_LINE.findall(text) or [text]
        values = tuple(dict.fromkeys(decode_key_text(line.strip()) for line in lines))
        name = name.strip()
        if not 1 <= len(name) <= 80 or len(name.splitlines()) != 1:
            raise CryptError("密钥名称须为 1–80 个字符")
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            keys = list(self._read_keys())
            selected = []
            for index, value in enumerate(values, 1):
                kind, secret = (SHARE_PASSWORD, value.encode("utf-8")) if isinstance(value, str) else (MASTER, value)
                existing = next((key for key in keys if key.kind == kind and secrets.compare_digest(key.secret, secret)), None)
                if existing:
                    selected.append(existing)
                    continue
                label = name if len(values) == 1 else f"{name[:74]} ({index})"
                if any(key.name.casefold() == label.casefold() for key in keys):
                    raise CryptError("已有同名密钥")
                key = Key(uuid.uuid4().hex, label, kind, secret)
                self._db.execute("INSERT INTO keys VALUES (?, ?, ?, ?)",
                                 (key.id, key.name, key.kind, dpapi_protect(secret)))
                keys.append(key)
                selected.append(key)
            self._cached = None
            return tuple(selected)

    def remove(self, key_id: str) -> None:
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute("UPDATE upload_settings SET key_id = NULL, enabled = 0 WHERE key_id = ?", (key_id,))
            self._db.execute("DELETE FROM keys WHERE id = ?", (key_id,))
            self._cached = None

    def set_upload(self, enabled: bool, key_id: str | None) -> None:
        with self._lock, self._db:
            self._db.execute("BEGIN IMMEDIATE")
            if key_id is not None and not self._db.execute("SELECT 1 FROM keys WHERE id = ?",
                                                          (key_id,)).fetchone():
                raise CryptError("上传密钥已移除，请重新选择")
            if enabled and key_id is None:
                raise CryptError("请先选择上传密钥")
            self._db.execute("UPDATE upload_settings SET key_id = ?, enabled = ? WHERE id = 1",
                             (key_id, enabled))
            self._cached = None
