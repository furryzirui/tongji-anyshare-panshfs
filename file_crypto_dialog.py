"""Explorer commands for explicitly changing a cloud file's encryption."""
import queue
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox, ttk

import httpx

import pansh_paths as paths
from pansh_api import AuthRequiredError, PanshAPI
from pansh_crypt import CryptError
from pansh_file_operations import inspect_file, resolve_item, transform_file
from pansh_keys import KeyStore
from pansh_manifests import FolderShares, is_manifest


class FileCryptoDialog:
    def __init__(self, root: tk.Tk, path: str, *, decrypt: bool):
        self.root = root
        self.path = path
        self.decrypt = decrypt
        self.item = None
        self.keys = []
        self.busy = False
        self.running = False
        self.results = queue.Queue()
        self.log = paths.configure_logging("file-crypto")
        self.title = "解密" if decrypt else "加密 / 更换密钥"
        root.title(f"PanshFS {self.title}")
        root.minsize(440, 210)
        root.iconbitmap(str(paths.resource_path("panshfs.ico")))
        root.protocol("WM_DELETE_WINDOW", self._close)

        body = ttk.Frame(root, padding=16)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text=path, wraplength=440).pack(fill="x")
        self.status = tk.StringVar()
        ttk.Label(body, textvariable=self.status, wraplength=440).pack(fill="x", pady=(8, 10))
        self.matched = tk.StringVar()
        self.matched_label = ttk.Label(body, textvariable=self.matched, wraplength=440)
        self.combo = ttk.Combobox(body, state="readonly", width=40)
        if not decrypt:
            self.target_label = ttk.Label(body, text="目标密钥")
            self.target_label.pack(anchor="w")
            self.combo.pack(fill="x", pady=(4, 8))
        self.progress = ttk.Progressbar(body, mode="indeterminate")
        self.progress.pack(fill="x", pady=(0, 12))
        actions = ttk.Frame(body)
        actions.pack(fill="x")
        self.action = ttk.Button(actions, text="解密" if decrypt else "加密", state="disabled", command=self._apply)
        self.action.pack(side="left")
        ttk.Button(actions, text="加密设置…", command=self._settings).pack(side="left", padx=6)
        self.refresh = ttk.Button(actions, text="重新检查", command=self._refresh)
        self.refresh.pack(side="left")
        ttk.Button(actions, text="关闭", command=self._close).pack(side="right")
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
            elif isinstance(error, FileNotFoundError):
                self.status.set("云端找不到该文件，或当前账号无权访问")
            elif isinstance(error, CryptError):
                self.status.set(str(error))
            else:
                self.status.set("操作失败，请检查网络或打开 PanshFS 日志查看详情")
        self.root.after(60, self._poll)

    def _refresh(self) -> None:
        if self.busy:
            return
        self.matched.set("")
        self.matched_label.pack_forget()

        def work():
            api = PanshAPI()
            store = KeyStore()
            try:
                item = resolve_item(api, self.path)
                if item.is_dir or is_manifest(item.name):
                    raise CryptError("请选择单个文件进行加密或解密")
                state = store.snapshot()
                with httpx.Client(follow_redirects=True) as client:
                    protection = inspect_file(api, client, item, state, FolderShares(api, client))
                return item, state, protection
            finally:
                store.close()
                api.close()

        self._run(work, self._ready, "正在检查文件和可用密钥…")

    def _ready(self, result) -> None:
        self.item, state, protected = result
        self.keys = list(state.keys)
        self.combo.configure(values=[key.label() for key in self.keys],
                             state="readonly" if self.keys else "disabled")
        if self.keys:
            self.combo.current(next((i for i, key in enumerate(self.keys) if key.id == state.upload_key_id), 0))
        else:
            self.combo.set("")
        if protected.ciphertext and not protected.match:
            self.status.set("已锁定 · 请在加密设置中添加匹配的密钥")
            return
        self.status.set("已解锁 · 云端为密文" if protected.ciphertext else "明文")
        if protected.match:
            self.matched.set(f"匹配密钥：{protected.match.key.label()}")
            self.matched_label.pack(fill="x", pady=(0, 8), before=self.target_label if not self.decrypt else self.progress)
        if self.decrypt and not protected.ciphertext:
            return
        if not self.decrypt:
            if not self.keys:
                self.status.set(self.status.get() + " · 请先在加密设置中添加密钥")
                return
            self.action.configure(text="更换密钥" if protected.ciphertext else "加密")
        self.action.configure(state="normal")

    def _apply(self) -> None:
        if self.busy or self.item is None:
            return
        index = self.combo.current()
        if self.decrypt:
            if not messagebox.askyesno("解密云端文件", f"将「{self.item.name}」的当前云端版本改为明文？",
                                       default="no", parent=self.root):
                return
            key_id = None
        else:
            if index < 0:
                return
            key_id = self.keys[index].id
        item = self.item
        self._run(lambda: transform_file(self.path, item, key_id=key_id), self._finished,
                  "正在处理文件并上传新版本…", mutation=True)

    def _finished(self, _result) -> None:
        self.status.set("云端当前版本已解密" if self.decrypt else "云端当前版本已加密")

    def _settings(self) -> None:
        subprocess.Popen(paths.launch_args("--keys"), creationflags=subprocess.CREATE_NO_WINDOW)

    def _close(self) -> None:
        if self.running:
            self.status.set("正在提交文件，请等待操作结束")
        else:
            self.root.destroy()


def main(path: str, *, decrypt: bool) -> None:
    root = tk.Tk()
    FileCryptoDialog(root, path, decrypt=decrypt)
    root.mainloop()
