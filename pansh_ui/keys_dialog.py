"""Create, import and manage local PanshFS keys."""
import sqlite3
import tkinter as tk
from functools import partial
from pathlib import PureWindowsPath
from tkinter import messagebox, ttk

import pansh_paths as paths
from pansh_crypt import CryptError
from pansh_keys import KeyStore, random_key_text

from .window import create_root, follow_width, pixels, size_window


class KeyDialog:
    def __init__(self, root: tk.Tk, store: KeyStore):
        self.root = root
        px = partial(pixels, root)
        self.store = store
        self.keys = {}
        self.status = tk.StringVar()
        root.title("PanshFS 加密设置")
        body = ttk.Frame(root, padding=px(14))
        body.pack(fill="both", expand=True)
        self.auto_encrypt = tk.BooleanVar()
        ttk.Checkbutton(body, text="新增文件自动加密", variable=self.auto_encrypt,
                        command=self._save_upload).pack(anchor="w", pady=(0, px(8)))
        upload = ttk.Frame(body)
        upload.pack(fill="x", pady=(0, px(10)))
        ttk.Label(upload, text="上传密钥").pack(side="left")
        self.upload_key = ttk.Combobox(upload, state="readonly")
        self.upload_key.pack(side="left", fill="x", expand=True, padx=(px(10), 0))
        self.upload_key.bind("<<ComboboxSelected>>", self._save_upload)
        self.upload_keys = []
        self.tree = ttk.Treeview(body, columns=("name", "preview"), height=7, show="headings", selectmode="browse")
        self.tree.heading("name", text="名称")
        self.tree.heading("preview", text="密钥预览")
        self.tree.column("name", minwidth=px(125), width=px(210))
        self.tree.column("preview", minwidth=px(145), width=px(255))
        self.tree.pack(fill="both", expand=True)

        action_row = ttk.Frame(body)
        action_row.pack(fill="x", pady=(px(10), 0))
        ttk.Button(action_row, text="添加密钥…", command=self._add).pack(side="left")
        self.copy_btn = ttk.Button(action_row, text="复制密钥…", command=self._copy, state="disabled")
        self.copy_btn.pack(side="left", padx=px(6))
        self.remove_btn = ttk.Button(action_row, text="删除密钥…", command=self._remove, state="disabled")
        self.remove_btn.pack(side="left")
        status = ttk.Label(body, textvariable=self.status)
        follow_width(status, px(500))
        status.pack(fill="x", pady=(px(8), 0))
        self.tree.bind("<<TreeviewSelect>>", self._selection_changed)
        self._refresh()
        size_window(root, size=(560, 360), minimum=(480, 270))

    def _refresh(self, selected: str = "") -> None:
        state = self.store.snapshot()
        self.keys = {key.id: key for key in state.keys}
        self.upload_keys = list(state.keys)
        self.auto_encrypt.set(state.encrypt_uploads)
        self.upload_key.configure(values=[key.label() for key in self.upload_keys],
                                  state="readonly" if self.upload_keys else "disabled")
        self.upload_key.set(state.upload_key.label() if state.upload_key else "请选择上传密钥")
        self.tree.delete(*self.tree.get_children())
        for key in self.keys.values():
            self.tree.insert("", "end", iid=key.id, values=(key.name, key.preview()))
        if selected in self.keys:
            self.tree.selection_set(selected)
            self.tree.see(selected)
        self._selection_changed()

    def _save_upload(self, _event=None) -> None:
        index = self.upload_key.current()
        enabled = self.auto_encrypt.get()
        key = self.upload_keys[index] if index >= 0 else None
        if enabled and key is None:
            self.auto_encrypt.set(False)
            self.status.set("请先选择上传密钥" if self.upload_keys else "请先添加密钥")
            return
        try:
            self.store.set_upload(enabled, key.id if key else None)
        except (CryptError, sqlite3.Error) as exc:
            messagebox.showerror("保存上传密钥失败", str(exc), parent=self.root)
            self._refresh()
            return
        self.status.set(f"新增文件将使用「{key.name}」自动加密" if enabled else "新增文件自动加密已关闭")

    def _selected(self):
        selected = self.tree.selection()
        return self.keys.get(selected[0]) if selected else None

    def _selection_changed(self, _event=None) -> None:
        state = "normal" if self._selected() else "disabled"
        self.copy_btn.configure(state=state)
        self.remove_btn.configure(state=state)

    def _add(self, source: str | None = None) -> None:
        px = partial(pixels, self.root)
        window = tk.Toplevel(self.root)
        window.title("添加密钥")
        window.transient(self.root)
        window.resizable(False, False)
        box = ttk.Frame(window, padding=px(14))
        box.pack(fill="both", expand=True)
        if source:
            ttk.Label(box, text=f"文件：{PureWindowsPath(source).name}", wraplength=px(350)).pack(anchor="w", pady=(0, px(8)))
        ttk.Label(box, text="名称").pack(anchor="w")
        name = ttk.Entry(box, width=52)
        name.pack(fill="x", pady=(px(3), px(8)))
        ttk.Label(box, text="密钥或完整分享信息").pack(anchor="w")
        value = tk.Text(box, width=49, height=4, wrap="char")
        value.pack(fill="x", pady=(px(3), px(8)))

        def generate():
            value.delete("1.0", "end")
            value.insert("1.0", random_key_text())

        def submit(_event=None):
            try:
                keys = self.store.add_all(name.get(), value.get("1.0", "end-1c"))
                self._refresh(keys[0].id)
            except (CryptError, sqlite3.Error) as exc:
                messagebox.showerror("保存失败", str(exc), parent=window)
                return
            window.destroy()
            self.status.set(f"已保存「{keys[0].name}」" if len(keys) == 1 else f"已添加 {len(keys)} 把密钥")
            mounted_file = source if source and PureWindowsPath(source).drive.upper() == paths.MOUNT.upper() and paths.mount_active() else None
            paths.refresh_explorer(mounted_file, remote_change=True)

        ttk.Button(box, text="随机生成", command=generate).pack(side="left")
        ttk.Button(box, text="保存", command=submit).pack(side="right")
        name.bind("<Return>", submit)
        window.bind("<Escape>", lambda _event: window.destroy())
        window.grab_set()
        name.focus_set()

    def _copy(self) -> None:
        key = self._selected()
        if not key:
            return
        if not messagebox.askokcancel("复制到剪贴板", f"将「{key.name}」的密钥内容复制到系统剪贴板？",
                                      parent=self.root):
            return
        from .clipboard import copy_to_clipboard

        if copy_to_clipboard(key.export_text(), self.root.winfo_id()):
            self.status.set(f"已复制「{key.name}」")
        else:
            self.status.set("剪贴板暂不可用，请重试")

    def _remove(self) -> None:
        key = self._selected()
        if not key:
            return
        if not messagebox.askyesno("删除密钥", f"从本机删除「{key.name}」？如需继续读取相关文件，请先保存密钥。",
                                   default="no", parent=self.root):
            return
        try:
            self.store.remove(key.id)
            self._refresh()
        except (CryptError, sqlite3.Error) as exc:
            messagebox.showerror("删除失败", str(exc), parent=self.root)
            return
        self.status.set(f"已删除「{key.name}」")
        paths.refresh_explorer(remote_change=True)


def main(*, add_for: str | None = None) -> None:
    root = create_root()
    try:
        store = KeyStore()
        try:
            dialog = KeyDialog(root, store)
            if add_for:
                root.after_idle(dialog._add, add_for)
            root.mainloop()
        finally:
            store.close()
    except (CryptError, sqlite3.Error):
        paths.configure_logging("keys").exception("cannot open key store")
        messagebox.showerror("PanshFS 加密设置", "无法打开本机密钥库，请查看 PanshFS 日志。", parent=root)
        root.destroy()
