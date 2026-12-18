"""System tray for mounting, account and local PanshFS settings."""
import ctypes
import logging
import os
import subprocess
import threading
import time
import webbrowser

import pystray
from PIL import Image, ImageDraw, ImageFont

import pansh_auth
import pansh_paths
from pansh_api import PanshAPI
from pansh_crypt import CryptError
from pansh_keys import KeyStore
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
    def __init__(self, keys: KeyStore):
        self.keys = keys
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

    def encrypt_uploads(self, _item) -> bool:
        try:
            return self.keys.snapshot().encrypt_uploads
        except Exception:
            LOG.exception("cannot load upload settings")
            return False

    def toggle_encrypt_uploads(self, icon, _item) -> None:
        try:
            self.keys.toggle_upload()
        except CryptError as exc:
            icon.notify(str(exc), "PanshFS")
            open_keys(icon)
        except Exception:
            LOG.exception("cannot change upload settings")
            icon.notify("无法修改加密上传设置，请查看日志", "PanshFS")


def mounted() -> bool:
    drive = ord(MOUNT[0].upper()) - ord("A")
    return bool(ctypes.windll.kernel32.GetLogicalDrives() & (1 << drive))


def _flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _start_fs_process(icon=None) -> None:
    global _proc
    if mounted():
        return
    if _proc and _proc.poll() is None:
        return
    try:
        with open(LOG_DIR / "fs-console.log", "ab") as out:
            _proc = subprocess.Popen(
                pansh_paths.launch_args("--fs"),
                cwd=str(DATA_DIR),
                creationflags=_flags(),
                stdout=out,
                stderr=out,
            )
    except Exception as exc:  # noqa: BLE001
        LOG.exception("fs launch failed")
        if icon:
            icon.notify(f"无法启动文件系统：{exc}", "PanshFS")
        return

    for _ in range(120):
        if mounted():
            break
        if _proc.poll() is not None:
            break
        time.sleep(0.25)
    LOG.info("mount requested, mounted=%s", mounted())
    if icon:
        icon.notify(
            f"{MOUNT} 已挂载" if mounted() else "挂载失败，请查看日志",
            "PanshFS",
        )


def _login_then_start(icon=None) -> None:
    try:
        pansh_auth.token()
    except Exception:
        try:
            with open(LOG_DIR / "login-console.log", "ab") as out:
                proc = subprocess.Popen(
                    pansh_paths.launch_args("--login"),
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
            return
    _start_fs_process(icon)


def _start_transition(action, icon=None) -> None:
    if not _transition.acquire(blocking=False):
        return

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


def toggle_mount(icon=None, item=None) -> None:
    _start_transition(stop_fs if mounted() else _login_then_start, icon)


def stop_fs(icon=None) -> bool:
    global _proc
    pansh_paths.request_stop()
    if _proc and _proc.poll() is None:
        try:
            _proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            if icon:
                icon.notify("正在等待文件系统退出，请稍后重试", "PanshFS")
            return False
    _proc = None
    if mounted():
        if icon:
            icon.notify(f"{MOUNT} 仍处于挂载状态", "PanshFS")
        return False
    LOG.info("unmounted")
    if icon:
        icon.notify(f"{MOUNT} 已卸载", "PanshFS")
    return True


def open_drive(icon=None, item=None) -> None:
    if mounted():
        os.startfile(MOUNT + "\\")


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
    if not stop_fs():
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


def make_icon() -> Image.Image:
    try:
        return Image.open(pansh_paths.resource_path("panshfs.ico")).convert("RGBA")
    except Exception:
        image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle((4, 4, 60, 60), radius=12, fill=(30, 110, 220, 255))
        try:
            font = ImageFont.truetype("arialbd.ttf", 38)
        except OSError:
            font = ImageFont.load_default()
        draw.text((21, 10), "P", fill=(255, 255, 255, 255), font=font)
        return image


class TrayIcon(pystray.Icon):
    """Refresh the dynamic menu on the native tray thread before opening it."""

    def _on_notify(self, wparam, lparam):
        if lparam == 0x0205:  # WM_RBUTTONUP
            self.update_menu()
        super()._on_notify(wparam, lparam)


def main() -> None:
    kernel = ctypes.windll.kernel32
    kernel.CreateMutexW.restype = ctypes.c_void_p
    mutex = kernel.CreateMutexW(None, False, ctypes.c_wchar_p("PanshFS_Tray"))
    if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        if mutex:
            kernel.CloseHandle(ctypes.c_void_p(mutex))
        return
    pansh_paths.ensure_dirs()
    pansh_paths.configure_logging("tray")
    settings = TraySettings(KeyStore())
    menu = pystray.Menu(
        pystray.MenuItem(lambda item: settings.quota, None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(lambda item: f"卸载 {MOUNT}" if mounted() else f"挂载 {MOUNT}", toggle_mount),
        pystray.MenuItem(f"打开 {MOUNT}", open_drive, enabled=lambda item: mounted()),
        pystray.MenuItem("打开网页版", open_web),
        pystray.MenuItem("加密上传", settings.toggle_encrypt_uploads, checked=settings.encrypt_uploads),
        pystray.MenuItem("加密设置…", open_keys),
        pystray.MenuItem(lambda item: "退出登录" if logged_in() else "登录…", toggle_login),
        pystray.MenuItem("打开日志", open_logs),
        pystray.MenuItem("清空缓存", clear_cache),
        pystray.MenuItem("退出", exit_tray),
    )
    icon = TrayIcon("panshfs", make_icon(), f"PanshFS ({MOUNT})", menu)

    def setup(current_icon):
        current_icon.visible = True
        _start_transition(_login_then_start, current_icon)
        threading.Thread(target=settings.refresh_quota, args=(current_icon,), daemon=True).start()

    try:
        icon.run(setup=setup)
    finally:
        settings.stop.set()
        settings.keys.close()
        if mutex:
            kernel.CloseHandle(ctypes.c_void_p(mutex))


if __name__ == "__main__":
    main()
