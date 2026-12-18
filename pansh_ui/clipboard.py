"""Native Windows clipboard helpers for the desktop dialogs."""
import ctypes
import time


def copy_to_clipboard(text: str, owner: int) -> bool:
    """Set CF_UNICODETEXT directly; avoids Tk's delayed-render clipboard."""
    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002
    k32 = ctypes.windll.kernel32
    u32 = ctypes.windll.user32
    k32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    k32.GlobalAlloc.restype = ctypes.c_void_p
    k32.GlobalLock.argtypes = [ctypes.c_void_p]
    k32.GlobalLock.restype = ctypes.c_void_p
    k32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    k32.GlobalFree.argtypes = [ctypes.c_void_p]
    k32.GlobalFree.restype = ctypes.c_void_p
    u32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    u32.SetClipboardData.restype = ctypes.c_void_p
    u32.OpenClipboard.argtypes = [ctypes.c_void_p]
    u32.OpenClipboard.restype = ctypes.c_bool
    u32.EmptyClipboard.restype = ctypes.c_bool
    u32.CloseClipboard.restype = ctypes.c_bool
    buf = (text + "\0").encode("utf-16-le")
    for _ in range(5):
        if u32.OpenClipboard(owner):
            break
        time.sleep(0.05)
    else:
        return False
    try:
        if not u32.EmptyClipboard():
            return False
        handle = k32.GlobalAlloc(GMEM_MOVEABLE, len(buf))
        if not handle:
            return False
        pointer = k32.GlobalLock(handle)
        if not pointer:
            k32.GlobalFree(handle)
            return False
        ctypes.memmove(pointer, buf, len(buf))
        k32.GlobalUnlock(handle)
        if not u32.SetClipboardData(CF_UNICODETEXT, handle):
            k32.GlobalFree(handle)
            return False
        return True
    finally:
        u32.CloseClipboard()
