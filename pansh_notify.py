"""Native Windows balloon notifications via Shell_NotifyIconW.

Used by standalone dialogs (e.g. the share-link downloader) that do not own a
pystray tray icon. No extra dependencies; falls back to taskbar flashing when
the shell rejects the notification.
"""
from __future__ import annotations

import ctypes
import logging
import uuid
from ctypes import wintypes

LOG = logging.getLogger("notify")


def notify_upload_failure(name: str, path: str) -> None:
    from pansh_paths import DATA_DIR
    # Cleanup has no Win32 status return. Let the tray show the saved local path.
    try:
        file = DATA_DIR / f"failed-upload-{uuid.uuid4().hex}.txt"
        staging = file.with_suffix(".part")
        staging.write_text(f"{name}\n{path}", encoding="utf-8")
        staging.replace(file)
        LOG.error("upload failed for %s, local temporary file %s", name, path)
    except OSError:
        LOG.exception("could not report failed upload")

NIM_ADD = 0
NIM_MODIFY = 1
NIM_DELETE = 2

NIF_MESSAGE = 0x01
NIF_ICON = 0x02
NIF_TIP = 0x04
NIF_INFO = 0x10

NIIF_INFO = 0x01
NIIF_WARNING = 0x02
NIIF_ERROR = 0x03
NIIF_RESPECT_QUIET_TIME = 0x80

WM_APP = 0x8000
WM_TRAY_CALLBACK = WM_APP + 1

IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
LR_DEFAULTSIZE = 0x0040

IDI_ERROR = 32513
IDI_WARNING = 32515
IDI_INFORMATION = 32516

FLASHW_TRAY = 0x00000002
FLASHW_TIMERNOFG = 0x0000000C


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", ctypes.c_void_p),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", ctypes.c_void_p),
        ("szTip", ctypes.c_wchar * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", ctypes.c_wchar * 256),
        ("uTimeoutOrVersion", wintypes.UINT),
        ("szInfoTitle", ctypes.c_wchar * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", GUID),
        ("hBalloonIcon", ctypes.c_void_p),
    ]


class FLASHWINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("hwnd", ctypes.c_void_p),
        ("dwFlags", wintypes.DWORD),
        ("uCount", wintypes.UINT),
        ("dwTimeout", wintypes.DWORD),
    ]


def _setup_win32():
    shell32 = ctypes.windll.shell32
    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL

    user32 = ctypes.windll.user32
    user32.LoadImageW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.UINT,
                                  ctypes.c_int, ctypes.c_int, wintypes.UINT]
    user32.LoadImageW.restype = ctypes.c_void_p
    user32.LoadIconW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    user32.LoadIconW.restype = ctypes.c_void_p
    user32.DestroyIcon.argtypes = [ctypes.c_void_p]
    user32.DestroyIcon.restype = wintypes.BOOL
    user32.FlashWindowEx.argtypes = [ctypes.POINTER(FLASHWINFO)]
    user32.FlashWindowEx.restype = wintypes.BOOL
    return shell32, user32


def _truncate(text: str, limit: int) -> str:
    text = (text or "").replace("\r", " ").replace("\n", " ")
    if len(text) <= limit:
        return text
    return text[:limit - 1] + "…"


class Notifier:
    """Show native balloon notifications from a window owned by this process."""

    def __init__(self, hwnd: int, icon_path: str | None = None, app_name: str = "PanshFS"):
        self._hwnd = int(hwnd or 0)
        self._app_name = app_name
        self._icon = None
        self._added = False
        self._shell32, self._user32 = _setup_win32()
        if icon_path:
            try:
                self._icon = self._user32.LoadImageW(
                    None, icon_path, IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE)
            except Exception:
                LOG.exception("load notification icon failed")
                self._icon = None

    def _base(self, flags: int) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = flags
        return nid

    def _default_icon(self, level: str):
        ident = {"error": IDI_ERROR, "warning": IDI_WARNING}.get(level, IDI_INFORMATION)
        try:
            return self._user32.LoadIconW(None, ctypes.c_void_p(ident))
        except Exception:
            return None

    def notify(self, title: str, message: str, *, level: str = "info",
               timeout_ms: int = 5000) -> bool:
        if not self._hwnd:
            self._flash()
            return False
        try:
            if not self._added:
                nid = self._base(NIF_ICON | NIF_TIP | NIF_MESSAGE)
                nid.uCallbackMessage = WM_TRAY_CALLBACK
                nid.hIcon = self._icon or self._default_icon(level)
                nid.szTip = _truncate(self._app_name, 127)
                if not self._shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)):
                    LOG.warning("Shell_NotifyIconW(NIM_ADD) failed")
                    self._flash()
                    return False
                self._added = True

            nid = self._base(NIF_INFO)
            nid.szInfoTitle = _truncate(title, 63)
            nid.szInfo = _truncate(message, 255)
            nid.dwInfoFlags = {
                "warning": NIIF_WARNING,
                "error": NIIF_ERROR,
            }.get(level, NIIF_INFO | NIIF_RESPECT_QUIET_TIME)
            nid.uTimeoutOrVersion = int(timeout_ms)
            if not self._shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid)):
                LOG.warning("Shell_NotifyIconW(NIM_MODIFY) failed")
                self._flash()
                return False
            return True
        except Exception:
            LOG.exception("notification failed")
            self._flash()
            return False

    def hide(self) -> None:
        """Remove the temporary tray icon (the balloon stays until dismissed)."""
        if not self._added:
            return
        try:
            nid = self._base(0)
            self._shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
        except Exception:
            LOG.exception("Shell_NotifyIconW(NIM_DELETE) failed")
        self._added = False

    def close(self) -> None:
        self.hide()
        if self._icon:
            try:
                self._user32.DestroyIcon(self._icon)
            except Exception:
                pass
            self._icon = None

    def _flash(self) -> None:
        try:
            if not self._hwnd:
                return
            info = FLASHWINFO(ctypes.sizeof(FLASHWINFO), self._hwnd,
                              FLASHW_TRAY | FLASHW_TIMERNOFG, 3, 0)
            self._user32.FlashWindowEx(ctypes.byref(info))
        except Exception:
            LOG.exception("FlashWindowEx failed")
