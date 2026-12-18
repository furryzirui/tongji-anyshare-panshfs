"""In-process Tongji AnyShare authentication built on Pansh's OAuth flow.

The Pansh package (MIT) already implements the Tongji web login and RSA
password encryption; this module wraps it in an app-owned credential store so
the frozen app never has to spawn the Pansh CLI.
"""
import os
import shutil
import stat
import time
from pathlib import Path

try:
    import truststore

    truststore.inject_into_ssl()
except Exception:
    pass

from pansh.auth import get_access_token, rsa_encrypt
from pansh.config import get_auth_file, load_profile_config, save_profile_config
from pansh.credentials import FileCredentialStore
from pansh.models import AuthRecord, CachedToken, ProfileConfig

from pansh_paths import AUTH_DIR

PROFILE = "tongji"
HOST = "yunpan.tongji.edu.cn"
AUTH_FILE = get_auth_file(PROFILE, auth_dir=AUTH_DIR)
PROFILE_FILE = AUTH_DIR / "profiles" / PROFILE / "profile.yaml"
LOGGED_OUT_FILE = AUTH_DIR / "logged-out"


class AuthRequiredError(RuntimeError):
    """Raised when there is no usable token and no refresh material."""


def _clear_readonly(path: Path) -> None:
    try:
        if path.exists():
            os.chmod(path, stat.S_IWRITE)
    except OSError:
        pass


def _store() -> FileCredentialStore:
    AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    _clear_readonly(AUTH_FILE)
    return FileCredentialStore(AUTH_FILE)


def _ensure_profile() -> ProfileConfig:
    AUTH_DIR.mkdir(parents=True, exist_ok=True)
    _clear_readonly(PROFILE_FILE)
    profile = load_profile_config(PROFILE, config_dir=AUTH_DIR)
    if profile.host != HOST or not profile.store_password or not profile.verify_tls:
        profile = ProfileConfig(host=HOST, store_password=True, verify_tls=True)
        save_profile_config(PROFILE, profile, config_dir=AUTH_DIR)
    return profile


def load() -> AuthRecord | None:
    if LOGGED_OUT_FILE.exists():
        return None
    try:
        record = _store().load()
    except Exception:
        return None
    if not record.username and not record.cached_token.token:
        if import_legacy():
            try:
                record = _store().load()
            except Exception:
                return None
        else:
            return None
    return record


def is_valid(record: AuthRecord | None = None) -> bool:
    record = record if record is not None else load()
    if record is None:
        return False
    token = record.cached_token.token
    expires = record.cached_token.expires or 0
    return bool(token and expires - 60 > time.time())


def login(username: str, password: str, *, remember: bool = True) -> AuthRecord:
    profile = _ensure_profile()
    encrypted = rsa_encrypt(password, profile.pubkey)
    token = get_access_token(
        f"https://{profile.host}:443/",
        username,
        encrypted,
        verify_tls=profile.verify_tls,
    )
    record = AuthRecord(
        username=username,
        encrypted=encrypted if remember else None,
        cached_token=CachedToken(token=token, expires=time.time() + 3600),
    )
    _store().save(record)
    LOGGED_OUT_FILE.unlink(missing_ok=True)
    return record


def refresh() -> AuthRecord:
    record = load()
    if record is None or not record.encrypted:
        raise AuthRequiredError("需要重新登录 AnyShare")
    profile = _ensure_profile()
    token = get_access_token(
        f"https://{profile.host}:443/",
        record.username or "",
        record.encrypted,
        verify_tls=profile.verify_tls,
    )
    record.cached_token = CachedToken(token=token, expires=time.time() + 3600)
    _store().save(record)
    return record


def token() -> str:
    record = load()
    if is_valid(record):
        return record.cached_token.token
    if record is not None and record.encrypted:
        return refresh().cached_token.token
    raise AuthRequiredError("需要登录 AnyShare")


def logout() -> None:
    AUTH_DIR.mkdir(parents=True, exist_ok=True)
    LOGGED_OUT_FILE.touch()
    _clear_readonly(AUTH_FILE)
    AUTH_FILE.unlink(missing_ok=True)


def import_legacy() -> bool:
    """Import an existing Pansh CLI profile once, so upgrades keep the login."""
    if AUTH_FILE.exists():
        return False
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        return False
    legacy = Path(local) / "pansh" / "pansh" / "profiles" / PROFILE
    source = legacy / "auth.json"
    if not source.exists():
        return False
    AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, AUTH_FILE)
    source_profile = legacy / "profile.yaml"
    if source_profile.exists():
        PROFILE_FILE.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_profile, PROFILE_FILE)
    return True


def username() -> str | None:
    record = load()
    return record.username if record else None
