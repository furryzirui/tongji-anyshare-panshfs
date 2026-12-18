"""System tray for mounting, account and local PanshFS settings."""
import ctypes
import logging
import os
import subprocess
import sys
import threading
import time
import webbrowser

import pystray
from PIL import Image, ImageDraw, ImageFont

import pansh_auth
import pansh_paths
from pansh_api import PanshAPI
from pansh_paths import CACHE_DIR, DATA_DIR, LOG_DIR, MOUNT

os.environ.setdefault("PYTHONIOENCODING", "utf-8")
LOG = logging.getLogger("tray")
_proc: subprocess.Popen | None = None
_transition = threading.Lock()


def _size_label(size: int) -> str:
    amount = float(size)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if amount < 1024 or unit == "PiB":
            return f"{amount:.1f} {unit}"
        amount /= 1024


class TraySettings:
    def __init__(self):
        self.quota = "云盘空间 · 正在查询…"
        self.stop = threading.Event()

    def refresh_quota(self, icon) -> None:
        next_fetch = 0.0
        was_logged_in = None
        while not self.stop.is_set():
            for failure in DATA_DIR.glob("failed-upload-*.txt"):
                try:
                    name, path = failure.read_text(encoding="utf-8").split("\n", 1)
                    failure.unlink(missing_ok=True)
                    icon.notify(f"{name} 上传失败，本地暂存于 {path}", "PanshFS")
                except (OSError, ValueError):
                    LOG.info("could not read upload status", exc_info=True)
            now = time.monotonic()
            signed_in = logged_in()
            if signed_in != was_logged_in:
                if signed_in and not _start_transition(_start_fs_process, icon):
                    self.stop.wait(2)
                    continue
                if not signed_in and owns_mount() and not _start_transition(stop_fs, icon):
                    self.stop.wait(2)
                    continue
            if signed_in != was_logged_in or now >= next_fetch:
                value = self._fetch_quota() if signed_in else "云盘空间 · 请登录"
                if value != self.quota and not self.stop.is_set():
                    self.quota = value
                was_logged_in = signed_in
                next_fetch = now + 60
            self.stop.wait(2)

    @staticmethod
    def _fetch_quota() -> str:
        try:
            api = PanshAPI()
            try:
                quota = api.quota()
            finally:
                api.close()
            if quota.get("allocated", 0) > 0:
                return f"云盘空间 · {_size_label(quota['used'])} / {_size_label(quota['allocated'])}"
        except Exception:
            LOG.info("quota unavailable", exc_info=True)
        return "云盘空间 · 暂不可用"


def drive_present() -> bool:
    drive = ord(MOUNT[0].upper()) - ord("A")
    return bool(ctypes.windll.kernel32.GetLogicalDrives() & (1 << drive))


def owns_mount() -> bool:
    kernel = ctypes.windll.kernel32
    kernel.OpenMutexW.restype = ctypes.c_void_p
    handle = kernel.OpenMutexW(0x00100000, False, ctypes.c_wchar_p(pansh_paths.mount_marker_name()))
    if not handle:
        return False
    kernel.CloseHandle(ctypes.c_void_p(handle))
    return True


def _flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _start_fs_process(icon=None) -> bool:
    global _proc
    if not logged_in():
        return False
    if drive_present():
        ours = owns_mount()
        if not ours and icon:
            icon.notify(f"{MOUNT} 已被其他设备占用", "PanshFS")
        return ours
    if owns_mount():
        return False
    if _proc and _proc.poll() is None:
        return False
    try:
        with open(LOG_DIR / "fs-console.log", "ab") as out:
            _proc = subprocess.Popen(
                pansh_paths.launch_args("--fs", "--mount", MOUNT),
                cwd=str(DATA_DIR),
                creationflags=_flags(),
                stdout=out,
                stderr=out,
            )
    except Exception as exc:  # noqa: BLE001
        LOG.exception("fs launch failed")
        if icon:
            icon.notify(f"无法启动文件系统：{exc}", "PanshFS")
        return False

    for _ in range(120):
        if owns_mount() and drive_present():
            break
        if _proc.poll() is not None:
            break
        time.sleep(0.25)
    mounted = owns_mount() and drive_present()
    LOG.info("mount requested, mounted=%s", mounted)
    if icon:
        icon.notify(
            f"{MOUNT} 已挂载" if mounted else "挂载失败，请查看日志",
            "PanshFS",
        )
    return mounted


def _login_then_start(icon=None) -> bool:
    try:
        pansh_auth.token()
    except Exception:
        try:
            with open(LOG_DIR / "login-console.log", "ab") as out:
                proc = subprocess.Popen(
                    pansh_paths.launch_args("--login", "--mount", MOUNT),
                    cwd=str(DATA_DIR),
                    creationflags=_flags(),
                    stdout=out,
                    stderr=out,
                )
            proc.wait()
        except Exception:
            LOG.exception("login launch failed")
        try:
            pansh_auth.token()
        except Exception:
            LOG.info("login not completed")
            if icon:
                icon.notify(f"登录后才能挂载 {MOUNT}", "PanshFS")
            return False
    return _start_fs_process(icon)


def _start_transition(action, icon=None) -> bool:
    if not _transition.acquire(blocking=False):
        return False

    def run():
        try:
            action(icon)
        except Exception:
            LOG.exception("tray action failed")
            if icon:
                icon.notify("操作失败，请查看 PanshFS 日志", "PanshFS")
        finally:
            _transition.release()

    threading.Thread(target=run, daemon=True).start()
    return True


def stop_fs(icon=None) -> bool:
    global _proc
    if not owns_mount() and (_proc is None or _proc.poll() is not None):
        return True
    pansh_paths.request_stop()
    if _proc and _proc.poll() is None:
        try:
            _proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            if icon:
                icon.notify("正在等待文件系统退出，请稍后重试", "PanshFS")
            return False
    _proc = None
    deadline = time.monotonic() + 30
    while owns_mount() and time.monotonic() < deadline:
        time.sleep(0.1)
    if owns_mount():
        if icon:
            icon.notify(f"{MOUNT} 仍处于挂载状态", "PanshFS")
        return False
    LOG.info("unmounted")
    return True


def open_drive(icon=None, item=None) -> None:
    if owns_mount() and drive_present():
        os.startfile(MOUNT + "\\")
        return

    def login_and_open(current_icon):
        if _login_then_start(current_icon):
            os.startfile(MOUNT + "\\")

    _start_transition(login_and_open, icon)


def open_web(icon=None, item=None) -> None:
    webbrowser.open("https://yunpan.tongji.edu.cn")


def open_logs(icon=None, item=None) -> None:
    pansh_paths.ensure_dirs()
    os.startfile(str(LOG_DIR))


def open_keys(icon=None, item=None) -> None:
    try:
        subprocess.Popen(
            pansh_paths.launch_args("--keys"),
            cwd=str(DATA_DIR),
            creationflags=_flags(),
        )
    except Exception as exc:  # noqa: BLE001
        LOG.exception("key manager launch failed")
        if icon:
            icon.notify(f"无法打开加密设置：{exc}", "PanshFS")


def logged_in() -> bool:
    record = pansh_auth.load()
    return bool(record and (record.encrypted or pansh_auth.is_valid(record)))


def toggle_login(icon=None, item=None) -> None:
    _start_transition(logout if logged_in() else _login_then_start, icon)


def logout(icon=None) -> None:
    if not stop_fs(icon):
        if icon:
            icon.notify("请在盘符卸载后再次退出登录", "PanshFS")
        return
    pansh_auth.logout()
    if icon:
        icon.notify("已退出登录", "PanshFS")


def clear_cache(icon=None, item=None) -> None:
    for path in CACHE_DIR.iterdir():
        if path.is_file() and path.suffix != ".part":
            try:
                path.unlink(missing_ok=True)
            except PermissionError:
                LOG.info("cache entry in use: %s", path.name)
    LOG.info("cache cleared")
    if icon:
        icon.notify("缓存已清空", "PanshFS")


def exit_tray(icon, item=None) -> None:
    def stop(current_icon):
        if stop_fs(current_icon):
            current_icon.stop()

    _start_transition(stop, icon)


def make_icon(size: int) -> Image.Image:
    try:
        with Image.open(pansh_paths.resource_path("panshfs.ico")) as icon:
            frame = min(icon.ico.sizes(), key=lambda extent: (extent[0] < size, abs(extent[0] - size)))
            return icon.ico.getimage(frame).convert("RGBA").resize((size, size), Image.Resampling.LANCZOS)
    except Exception:
        image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle((4, 4, 60, 60), radius=12, fill=(30, 110, 220, 255))
        try:
            font = ImageFont.truetype("arialbd.ttf", 38)
        except OSError:
            font = ImageFont.load_default()
        draw.text((21, 10), "P", fill=(255, 255, 255, 255), font=font)
        return image.resize((size, size), Image.Resampling.LANCZOS)


class TrayIcon(pystray.Icon):
    """Refresh the dynamic menu on the native tray thread before opening it."""

    def _on_notify(self, wparam, lparam):
        if lparam == 0x0205:  # WM_RBUTTONUP
            self.update_menu()
        super()._on_notify(wparam, lparam)

    def _on_display_change(self, wparam, lparam):
        if self.visible:
            self.icon = make_icon(ctypes.windll.user32.GetSystemMetrics(49))  # SM_CXSMICON
        super()._on_display_change(wparam, lparam)


def main() -> None:
    ctypes.windll.user32.SetProcessDPIAware()
    kernel = ctypes.windll.kernel32
    kernel.CreateMutexW.restype = ctypes.c_void_p
    mutex = kernel.CreateMutexW(None, False, ctypes.c_wchar_p("PanshFS_Tray"))
    if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        if mutex:
            kernel.CloseHandle(ctypes.c_void_p(mutex))
        return
    pansh_paths.ensure_dirs()
    pansh_paths.configure_logging("tray")
    if getattr(sys, "frozen", False):
        try:
            from pansh_file_association import register
            register()
        except OSError:
            logging.exception("Could not register the .psfenc file type")
    settings = TraySettings()
    exit_event = pansh_paths.create_stop_event(pansh_paths.TRAY_EXIT_EVENT_NAME)
    menu = pystray.Menu(
        pystray.MenuItem(lambda item: settings.quota, None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("打开云盘", open_drive),
        pystray.MenuItem("打开网页版", open_web),
        pystray.MenuItem("加密设置…", open_keys),
        pystray.MenuItem(lambda item: "退出登录" if logged_in() else "登录…", toggle_login),
        pystray.MenuItem("打开日志", open_logs),
        pystray.MenuItem("清空缓存", clear_cache),
        pystray.MenuItem("退出", exit_tray),
    )
    icon = TrayIcon("panshfs", make_icon(ctypes.windll.user32.GetSystemMetrics(49)), f"PanshFS ({MOUNT})", menu)

    def watch_exit():
        while not settings.stop.is_set():
            if pansh_paths.wait_stop(exit_event, 250) and _start_transition(exit_for_setup, icon):
                return
            if pansh_paths.wait_stop(exit_event, 0):
                settings.stop.wait(0.25)

    def exit_for_setup(current_icon):
        if stop_fs(current_icon):
            current_icon.stop()

    def setup(current_icon):
        current_icon.visible = True
        threading.Thread(target=settings.refresh_quota, args=(current_icon,), daemon=True).start()

    watcher = threading.Thread(target=watch_exit, daemon=True) if exit_event else None
    if watcher:
        watcher.start()

    try:
        icon.run(setup=setup)
    finally:
        settings.stop.set()
        if watcher:
            watcher.join()
            pansh_paths.close_stop_event(exit_event)
        if mutex:
            kernel.CloseHandle(ctypes.c_void_p(mutex))


if __name__ == "__main__":
    main()
