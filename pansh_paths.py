"""Central paths, logging, mount point, and frozen-resource helpers."""
import ctypes
import hashlib
import os
import sys
from contextlib import contextmanager
from pathlib import Path

APP_NAME = "PanshFS"
LOCKED_SUFFIX = ".psfenc"
TRAY_EXIT_EVENT_NAME = r"Local\PanshFS_TrayExit"


def _data_root() -> Path:
    override = os.environ.get("PANSHFS_DATA_DIR")
    if override:
        return Path(override)
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local) / APP_NAME / "data"


DATA_DIR = _data_root()
CACHE_DIR = DATA_DIR / "cache"
TMP_DIR = DATA_DIR / "tmp"
LOG_DIR = DATA_DIR / "logs"
AUTH_DIR = DATA_DIR / "auth"


def _download_dir() -> Path:
    override = os.environ.get("PANSHFS_DOWNLOAD_DIR")
    if override:
        return Path(override)
    return Path.home() / "Downloads" / APP_NAME


DOWNLOAD_DIR = _download_dir()


def get_mount() -> str:
    value = os.environ.get("PANSHFS_MOUNT", "P:").strip()
    return value or "P:"


MOUNT = get_mount()
STOP_EVENT_NAME = rf"Local\PanshFS_Stop_{MOUNT[0].upper()}"
REMOTE_CHANGE_FILE = DATA_DIR / "remote-change"


def remote_change_stamp() -> int:
    try:
        return REMOTE_CHANGE_FILE.stat().st_mtime_ns
    except FileNotFoundError:
        return 0


def refresh_explorer(path: str | None = None, *, remote_change=False) -> None:
    if remote_change:
        try:
            REMOTE_CHANGE_FILE.touch()
        except OSError:
            import logging
            logging.exception("could not invalidate WinFsp metadata after a cloud change")
    shell = ctypes.windll.shell32
    shell.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
    shell.SHChangeNotify.restype = None
    if path:
        shell.SHChangeNotify(0x00000800, 0x0005, ctypes.c_wchar_p(path), None)  # ATTRIBUTES
    if path:
        shell.SHChangeNotify(0x00002000, 0x0005, ctypes.c_wchar_p(path), None)  # UPDATEITEM
    parent = str(Path(path).parent) if path else MOUNT + "\\"
    shell.SHChangeNotify(0x00001000, 0x0005, ctypes.c_wchar_p(parent), None)  # UPDATEDIR


def mount_marker_name() -> str:
    return rf"Local\PanshFS_Mount_{MOUNT[0].upper()}"


def mount_marker():
    return _make_mutex(mount_marker_name())


def mount_active(drive: str = MOUNT) -> bool:
    kernel = ctypes.windll.kernel32
    kernel.OpenMutexW.restype = ctypes.c_void_p
    handle = kernel.OpenMutexW(0x00100000, False, ctypes.c_wchar_p(rf"Local\PanshFS_Mount_{drive[0].upper()}"))
    if not handle:
        return False
    kernel.CloseHandle(ctypes.c_void_p(handle))
    return True


def _make_mutex(name: str):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel.CreateMutexW.restype = ctypes.c_void_p
    handle = kernel.CreateMutexW(None, False, name)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


@contextmanager
def cloud_write_lock(docid: str):
    """Serialize replacements of the same cloud object between local processes."""
    digest = hashlib.sha256(docid.encode("utf-8")).hexdigest()
    handle = _make_mutex(rf"Local\PanshFS_Write_{digest}")
    kernel = _k32()
    try:
        result = kernel.WaitForSingleObject(ctypes.c_void_p(handle), 30000)
        if result not in (0, 0x80):
            raise TimeoutError("文件有其他操作正在写入，请稍后重试")
        try:
            yield
        finally:
            kernel.ReleaseMutex(ctypes.c_void_p(handle))
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))


def ensure_dirs() -> None:
    for path in (DATA_DIR, CACHE_DIR, TMP_DIR, LOG_DIR, AUTH_DIR):
        path.mkdir(parents=True, exist_ok=True)


def resource_path(name: str) -> Path:
    base = getattr(sys, "_MEIPASS", None)
    return (Path(base) if base else Path(__file__).resolve().parent) / name


def launch_args(*args: str) -> list[str]:
    """Arguments for launching a PanshFS mode from the tray or share dialog."""
    if getattr(sys, "frozen", False):
        return [sys.executable, *args]
    return [sys.executable, str(Path(__file__).resolve().with_name("panshfs_main.py")), *args]


def configure_logging(name: str):
    import logging
    from logging.handlers import RotatingFileHandler

    ensure_dirs()
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = RotatingFileHandler(
            LOG_DIR / f"{name}.log",
            maxBytes=2_000_000,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
    return logger


def _k32():
    k32 = ctypes.windll.kernel32
    k32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_bool, ctypes.c_wchar_p]
    k32.CreateEventW.restype = ctypes.c_void_p
    k32.OpenEventW.argtypes = [ctypes.c_uint, ctypes.c_bool, ctypes.c_wchar_p]
    k32.OpenEventW.restype = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    k32.WaitForSingleObject.restype = ctypes.c_uint
    k32.SetEvent.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    return k32


def create_stop_event(name: str = STOP_EVENT_NAME):
    k32 = _k32()
    handle = k32.CreateEventW(None, True, False, name)
    if handle:
        k32.ResetEvent(ctypes.c_void_p(handle))
    return handle


def wait_stop(handle, timeout_ms: int = 1000) -> bool:
    return _k32().WaitForSingleObject(ctypes.c_void_p(handle), timeout_ms) == 0


def request_stop(name: str = STOP_EVENT_NAME) -> bool:
    k32 = _k32()
    handle = k32.OpenEventW(0x0002, False, name)
    if handle:
        k32.SetEvent(ctypes.c_void_p(handle))
        k32.CloseHandle(ctypes.c_void_p(handle))
    return bool(handle)


def close_stop_event(handle) -> None:
    if handle:
        _k32().CloseHandle(ctypes.c_void_p(handle))
