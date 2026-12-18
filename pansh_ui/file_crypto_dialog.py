"""Explorer commands for changing a local or cloud file's encryption."""
import queue
import subprocess
import threading
import tkinter as tk
from functools import partial
from pathlib import Path, PureWindowsPath
from tkinter import messagebox, ttk

import httpx

import pansh_paths as paths
from pansh_names import strip_locked_suffix
from pansh_api import AuthRequiredError, PanshAPI
from pansh_crypt import CryptError
from pansh_file_operations import change_local_encryption, inspect_file, inspect_local_file, resolve_item, transform_file
from pansh_keys import KeyStore
from pansh_manifests import FolderShares, is_manifest

from .window import create_root, follow_width, pixels, size_window


class FileCryptoDialog:
    def __init__(self, root: tk.Tk, path: str, *, prefer_plain: bool):
        self.root = root
        px = partial(pixels, root)
        self.path = path
        self.prefer_plain = prefer_plain
        drive = PureWindowsPath(path).drive.upper()
        self.local_file = drive != paths.MOUNT.upper() or not paths.mount_active(drive)
        self.applied_key_id = None
        self.success = ""
        self.item = None
        self.protected = None
        self.keys = []
        self.busy = False
        self.running = False
        self.results = queue.Queue()
        self.log = paths.configure_logging("file-crypto")
        root.title("PanshFS 文件加解密")
        root.protocol("WM_DELETE_WINDOW", self._close)

        body = ttk.Frame(root, padding=px(16))
        body.pack(fill="both", expand=True)
        self.path_display = tk.StringVar(value=path)
        path_label = ttk.Label(body, textvariable=self.path_display)
        follow_width(path_label, px(435))
        path_label.pack(fill="x")
        self.status = tk.StringVar()
        status_label = ttk.Label(body, textvariable=self.status)
        follow_width(status_label, px(435))
        status_label.pack(fill="x", pady=(px(8), px(10)))
        self.matched = tk.StringVar()
        self.matched_label = ttk.Label(body, textvariable=self.matched)
        follow_width(self.matched_label, px(435))
        self.combo = ttk.Combobox(body, state="readonly", width=40)
        self.target_label = ttk.Label(body, text="加密方式")
        self.target_label.pack(anchor="w")
        self.combo.pack(fill="x", pady=(px(4), px(8)))
        self.combo.bind("<<ComboboxSelected>>", self._choice_changed)
        self.progress = ttk.Progressbar(body, mode="indeterminate")
        self.progress.pack(fill="x", pady=(0, px(12)))
        actions = ttk.Frame(body)
        actions.pack(fill="x")
        self.action = ttk.Button(actions, text="应用", state="disabled", command=self._apply)
        self.action.pack(side="left")
        ttk.Button(actions, text="加密设置…", command=self._settings).pack(side="left", padx=px(6))
        self.refresh = ttk.Button(actions, text="重新检查", command=self._refresh)
        self.refresh.pack(side="left")
        ttk.Button(actions, text="关闭", command=self._close).pack(side="right")
        size_window(root, size=(510, 285), minimum=(470, 245))
        root.after(60, self._poll)
        self._refresh()

    def _run(self, work, done, description: str, *, mutation=False) -> None:
        self.busy = True
        self.running = mutation
        self.action.configure(state="disabled")
        self.refresh.configure(state="disabled")
        self.combo.configure(state="disabled")
        self.progress.start(12)
        self.status.set(description)

        def worker():
            try:
                self.results.put((done, work(), None))
            except Exception as exc:
                self.log.exception("file encryption operation failed")
                self.results.put((done, None, exc))

        threading.Thread(target=worker, daemon=not mutation).start()

    def _poll(self) -> None:
        try:
            done, result, error = self.results.get_nowait()
        except queue.Empty:
            pass
        else:
            self.busy = False
            self.running = False
            self.progress.stop()
            self.refresh.configure(state="normal")
            if error is None:
                done(result)
            elif isinstance(error, AuthRequiredError):
                self.status.set("请先从托盘登录 AnyShare")
            elif isinstance(error, FileExistsError):
                self.status.set(str(error))
                if self.combo['values']:
                    self.combo.configure(state="readonly")
                self._choice_changed()
            elif isinstance(error, FileNotFoundError):
                self.status.set("找不到本地文件" if self.local_file else "云端找不到该文件，或当前账号无权访问")
            elif isinstance(error, CryptError):
                self.status.set(str(error))
            else:
                self.status.set("无法写入本地文件，请检查文件或目录权限" if self.local_file
                                else "操作失败，请检查网络或打开 PanshFS 日志查看详情")
        self.root.after(60, self._poll)

    def _refresh(self) -> None:
        if self.busy:
            return
        self.matched.set("")
        self.matched_label.pack_forget()

        def work():
            store = KeyStore()
            try:
                state = store.snapshot()
                if self.local_file:
                    file = Path(self.path)
                    if not file.is_file():
                        raise FileNotFoundError(self.path)
                    return file, state, inspect_local_file(file, state)
                api = PanshAPI()
                try:
                    item = resolve_item(api, self.path)
                    if item.is_dir or is_manifest(item.name):
                        raise CryptError("请选择单个文件进行加密或解密")
                    with httpx.Client(follow_redirects=True) as client:
                        protection = inspect_file(api, client, item, state, FolderShares(api, client))
                    return item, state, protection
                finally:
                    api.close()
            finally:
                store.close()

        self._run(work, self._ready, "正在检查文件和可用密钥…")

    def _ready(self, result) -> None:
        px = partial(pixels, self.root)
        self.item, state, self.protected = result
        self.keys = list(state.keys)
        protected = self.protected
        values = ["不加密", *(key.label() for key in self.keys)]
        self.combo.configure(values=values, state="readonly")
        selected = 0
        if protected.ciphertext and not protected.match:
            self.status.set("已锁定 · 请在加密设置中添加匹配的密钥")
            self.combo.current(0)
            self.combo.configure(state="disabled")
            return
        location = "本地" if self.local_file else "云端"
        self.status.set(self.success or (f"已解锁 · {location}为密文" if protected.ciphertext else "明文"))
        self.success = ""
        if protected.match:
            self.matched.set(f"匹配密钥：{protected.match.key.label()}")
            self.matched_label.pack(fill="x", pady=(0, px(8)), before=self.target_label)
            if not self.prefer_plain:
                if protected.match.owns_header:
                    selected = next(i for i, key in enumerate(self.keys, 1) if key.id == protected.match.key.id)
                else:
                    selected = -1
        elif self.keys:
            selected = next((i for i, key in enumerate(self.keys, 1) if key.id == state.upload_key_id), 1)
        else:
            self.status.set("明文 · 请先在加密设置中添加密钥")
        if selected < 0:
            self.combo.set("")
        else:
            self.combo.current(selected)
        self._choice_changed()

    def _choice_changed(self, _event=None) -> None:
        index = self.combo.current()
        protected = self.protected
        if self.busy or index < 0 or protected is None or (protected.ciphertext and not protected.match):
            self.action.configure(state="disabled")
            return
        if index == 0:
            enabled = protected.ciphertext
        else:
            match = protected.match
            enabled = not (match and match.owns_header and match.key.id == self.keys[index - 1].id)
        self.action.configure(state="normal" if enabled else "disabled")

    def _apply(self) -> None:
        if self.busy or self.action.instate(["disabled"]):
            return
        index = self.combo.current()
        item = self.item
        if index == 0:
            message = (f"将本地文件「{item.name}」替换为明文并移除 .psfenc 后缀？" if self.local_file
                       else f"将「{item.name}」的当前云端版本改为明文？")
            if not messagebox.askyesno("解密文件", message,
                                       default="no", parent=self.root):
                return
            key_id = None
        else:
            key_id = self.keys[index - 1].id
        self.applied_key_id = key_id
        if self.local_file:
            self._run(lambda: change_local_encryption(item, key_id=key_id), self._finished,
                      "正在处理本地文件…", mutation=True)
        else:
            self._run(lambda: transform_file(self.path, item, key_id=key_id), self._finished,
                      "正在处理文件并上传新版本…", mutation=True)

    def _finished(self, item) -> None:
        self.path = str(item) if self.local_file else str(Path(self.path).with_name(item.name))
        shown_name = item.name if self.local_file or self.applied_key_id is None else strip_locked_suffix(item.name)
        self.path_display.set(str(Path(self.path).with_name(shown_name)))
        action = "解密" if self.applied_key_id is None else "加密"
        self.success = f"本地文件已{action}" if self.local_file else f"云端当前版本已{action}"
        self.prefer_plain = False
        self._refresh()

    def _settings(self) -> None:
        if not self.busy:
            self._run(lambda: subprocess.run(paths.launch_args("--keys", "--mount", paths.MOUNT),
                                             creationflags=subprocess.CREATE_NO_WINDOW),
                      lambda _: self._refresh(), "密钥设置已打开…")

    def _close(self) -> None:
        if self.running:
            self.status.set("正在提交文件，请等待操作结束")
        else:
            self.root.destroy()


def main(path: str, *, prefer_plain=False) -> None:
    root = create_root()
    FileCryptoDialog(root, path, prefer_plain=prefer_plain)
    root.mainloop()
