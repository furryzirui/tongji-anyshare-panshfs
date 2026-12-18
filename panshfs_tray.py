"""System tray for PanshFS: mount/unmount P:, login, share, logs."""
import ctypes
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
import webbrowser

import pystray
from PIL import Image, ImageDraw, ImageFont

import pansh_auth
import pansh_paths
from pansh_paths import CACHE_DIR, DATA_DIR, LOG_DIR, MOUNT, TMP_DIR

os.environ.setdefault("PYTHONIOENCODING", "utf-8")
LOG = logging.getLogger("tray")
_proc: subprocess.Popen | None = None


def mounted() -> bool:
    return os.path.exists(MOUNT + "\\")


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
            "P: 已挂载" if mounted() else "挂载失败，查看“打开日志”",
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
                icon.notify("未登录，P: 未挂载", "PanshFS")
            return
    _start_fs_process(icon)


def start_fs(icon=None, item=None) -> None:
    threading.Thread(target=_login_then_start, args=(icon,), daemon=True).start()


def stop_fs(icon=None, item=None) -> None:
    global _proc
    pansh_paths.request_stop()
    if _proc and _proc.poll() is None:
        try:
            _proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _proc.kill()
    _proc = None
    LOG.info("unmounted")
    if icon:
        icon.notify("P: 已卸载", "PanshFS")


def open_drive(icon=None, item=None) -> None:
    if mounted():
        os.startfile(MOUNT + "\\")


def open_web(icon=None, item=None) -> None:
    webbrowser.open("https://yunpan.tongji.edu.cn")


def open_logs(icon=None, item=None) -> None:
    pansh_paths.ensure_dirs()
    os.startfile(str(LOG_DIR))


def share_link(icon=None, item=None) -> None:
    try:
        subprocess.Popen(
            pansh_paths.launch_args("--share", "--source", "tray"),
            cwd=str(DATA_DIR),
            creationflags=_flags(),
        )
    except Exception as exc:  # noqa: BLE001
        LOG.exception("share dialog launch failed")
        if icon:
            icon.notify(f"无法打开分享窗口：{exc}", "PanshFS")


def link_download(icon=None, item=None) -> None:
    try:
        subprocess.Popen(
            pansh_paths.launch_args("--link-dl"),
            cwd=str(DATA_DIR),
            creationflags=_flags(),
        )
    except Exception as exc:  # noqa: BLE001
        LOG.exception("link download dialog launch failed")
        if icon:
            icon.notify(f"无法打开下载窗口：{exc}", "PanshFS")


def open_vault(icon=None, item=None) -> None:
    try:
        subprocess.Popen(
            pansh_paths.launch_args("--vault"),
            cwd=str(DATA_DIR),
            creationflags=_flags(),
        )
    except Exception as exc:  # noqa: BLE001
        LOG.exception("vault dialog launch failed")
        if icon:
            icon.notify(f"无法打开保险库窗口：{exc}", "PanshFS")


def login(icon=None, item=None) -> None:
    threading.Thread(target=_login_then_start, args=(icon,), daemon=True).start()


def logout(icon=None, item=None) -> None:
    stop_fs()
    pansh_auth.logout()
    if icon:
        icon.notify("已退出登录", "PanshFS")


def clear_cache(icon=None, item=None) -> None:
    for directory in (CACHE_DIR, TMP_DIR):
        if directory.exists():
            shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir(parents=True, exist_ok=True)
    LOG.info("cache cleared")
    if icon:
        icon.notify("缓存已清空", "PanshFS")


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


def main() -> None:
    mutex = ctypes.windll.kernel32.CreateMutexW(None, False, ctypes.c_wchar_p("PanshFS_Tray"))
    if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        return
    pansh_paths.ensure_dirs()
    pansh_paths.configure_logging("tray")
    start_fs()
    menu = pystray.Menu(
        pystray.MenuItem("挂载 P:", start_fs, enabled=lambda item: not mounted()),
        pystray.MenuItem("卸载 P:", stop_fs, enabled=lambda item: mounted()),
        pystray.MenuItem("打开 P:", open_drive),
        pystray.MenuItem("打开网页版", open_web),
        pystray.MenuItem("分享…", share_link),
        pystray.MenuItem("解析分享链接…", link_download),
        pystray.MenuItem("保险库…", open_vault),
        pystray.MenuItem("登录…", login),
        pystray.MenuItem("退出登录", logout),
        pystray.MenuItem("打开日志", open_logs),
        pystray.MenuItem("清空缓存", clear_cache),
        pystray.MenuItem("退出", lambda icon, item: (stop_fs(), icon.stop())),
    )
    icon = pystray.Icon("panshfs", make_icon(), "PanshFS (P:)", menu)
    icon.run()


if __name__ == "__main__":
    main()
