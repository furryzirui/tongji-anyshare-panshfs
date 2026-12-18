"""Size Tk dialogs consistently at the Windows display's DPI."""
import ctypes
import tkinter as tk
from ctypes import wintypes
from tkinter import font, ttk

from pansh_paths import resource_path


class MonitorInfo(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD),
        ("monitor", wintypes.RECT),
        ("work", wintypes.RECT),
        ("flags", wintypes.DWORD),
    ]


def create_root() -> tk.Tk:
    # Set the DPI mode before Tk creates any windows when running from source.
    # The frozen executable already declares the same mode in its manifest.
    ctypes.windll.user32.SetProcessDPIAware()
    root = tk.Tk()
    try:
        root.iconbitmap(default=str(resource_path("panshfs.ico")))
    except tk.TclError:
        pass
    row_height = font.nametofont("TkDefaultFont", root=root).metrics("linespace")
    ttk.Style(root).configure("Treeview", rowheight=row_height + pixels(root, 5))
    return root


def pixels(window: tk.Misc, value: int) -> int:
    """Convert a measurement at 96 DPI to Tk's display pixels."""
    return round(value * float(window.tk.call("tk", "scaling")) * 0.75)


def _work_size(window: tk.Misc) -> tuple[int, int]:
    user = ctypes.windll.user32
    user.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
    user.MonitorFromWindow.restype = wintypes.HANDLE
    user.GetMonitorInfoW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MonitorInfo)]
    monitor = user.MonitorFromWindow(window.winfo_id(), 2)
    info = MonitorInfo(ctypes.sizeof(MonitorInfo))
    if user.GetMonitorInfoW(monitor, ctypes.byref(info)):
        return info.work.right - info.work.left, info.work.bottom - info.work.top
    return window.winfo_screenwidth(), window.winfo_screenheight()


def size_window(window: tk.Tk | tk.Toplevel, *, size: tuple[int, int], minimum: tuple[int, int]) -> None:
    window.update_idletasks()
    work_width, work_height = _work_size(window)
    limit_width = max(1, work_width - pixels(window, 36))
    limit_height = max(1, work_height - pixels(window, 64))
    width = max(pixels(window, size[0]), window.winfo_reqwidth())
    height = max(pixels(window, size[1]), window.winfo_reqheight())
    window.geometry(f"{min(width, limit_width)}x{min(height, limit_height)}")
    window.minsize(min(pixels(window, minimum[0]), limit_width), min(pixels(window, minimum[1]), limit_height))


def follow_width(label: ttk.Label, limit: int) -> None:
    """Wrap long text to the label's allocated width on smaller displays."""
    label.configure(wraplength=limit)

    def resize(event):
        width = min(limit, max(1, event.width))
        if int(label.cget("wraplength")) != width:
            label.configure(wraplength=width)

    label.bind("<Configure>", resize, add="+")
