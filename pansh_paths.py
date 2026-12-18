"""Central paths, logging, mount point, and frozen-resource helpers."""
import ctypes
import os
import sys
from pathlib import Path

APP_NAME = "PanshFS"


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
STOP_EVENT_NAME = r"Local\PanshFS_Stop"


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


def create_stop_event():
    k32 = _k32()
    handle = k32.CreateEventW(None, True, False, STOP_EVENT_NAME)
    if handle:
        k32.ResetEvent(ctypes.c_void_p(handle))
    return handle


def wait_stop(handle, timeout_ms: int = 1000) -> bool:
    return _k32().WaitForSingleObject(ctypes.c_void_p(handle), timeout_ms) == 0


def request_stop() -> None:
    k32 = _k32()
    handle = k32.OpenEventW(0x0002, False, STOP_EVENT_NAME)
    if not handle:
        handle = k32.CreateEventW(None, True, False, STOP_EVENT_NAME)
    if handle:
        k32.SetEvent(ctypes.c_void_p(handle))
        k32.CloseHandle(ctypes.c_void_p(handle))


def close_stop_event(handle) -> None:
    if handle:
        _k32().CloseHandle(ctypes.c_void_p(handle))
