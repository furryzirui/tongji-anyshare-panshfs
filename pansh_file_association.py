"""Register PanshFS as a Windows handler for its encrypted file extension."""
import ctypes
import subprocess
import winreg

from pansh_paths import LOCKED_SUFFIX, launch_args, resource_path

PROG_ID = "PanshFS.EncryptedFile"
APP = r"Software\Classes\Applications\PanshFS.exe"
CLASSES = r"Software\Classes"
TITLE = "PanshFS 加密文件"


def _value(path: str, name: str = "") -> str:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return ""


def _set(path: str, name: str, value: str) -> bool:
    if value and _value(path, name) == value:
        return False
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as key:
        try:
            if winreg.QueryValueEx(key, name) == (value, winreg.REG_SZ):
                return False
        except FileNotFoundError:
            pass
        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
        return True


def _delete(path: str, name: str) -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
            return True
    except FileNotFoundError:
        return False


def register() -> None:
    extension = f"{CLASSES}\\{LOCKED_SUFFIX}"
    prog = f"{CLASSES}\\{PROG_ID}"
    command = subprocess.list2cmdline(launch_args("--add-key-for")) + ' "%1"'
    icon = f'"{resource_path("panshfs.ico")}",0'
    values = [
        (prog, "", TITLE),
        (prog, "AlwaysShowExt", ""),
        (prog, "InfoTip", "双击打开 PanshFS 加密设置并添加密钥"),
        (prog + r"\DefaultIcon", "", icon),
        (prog + r"\shell\open\command", "", command),
        (APP, "FriendlyAppName", "PanshFS"),
        (APP + r"\SupportedTypes", LOCKED_SUFFIX, ""),
        (APP + r"\shell\open\command", "", command),
        (extension + r"\OpenWithProgids", PROG_ID, ""),
    ]
    if not _value(extension):
        values.append((extension, "", PROG_ID))
    changed = False
    for path, name, value in values:
        changed |= _set(path, name, value)
    if changed:
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)


def unregister() -> None:
    extension = f"{CLASSES}\\{LOCKED_SUFFIX}"
    prog = f"{CLASSES}\\{PROG_ID}"
    if _value(extension) == PROG_ID:
        _delete(extension, "")
    _delete(extension + r"\OpenWithProgids", PROG_ID)
    _delete(APP + r"\SupportedTypes", LOCKED_SUFFIX)
    _delete(APP + r"\shell\open\command", "")
    _delete(APP, "FriendlyAppName")
    for subkey in (r"\shell\open\command", r"\shell\open", r"\shell", r"\DefaultIcon", ""):
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, prog + subkey)
        except FileNotFoundError:
            pass
    ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)
