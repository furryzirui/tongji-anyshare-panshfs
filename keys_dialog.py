"""Create, import and manage local PanshFS keys."""
import sqlite3
import tkinter as tk
from tkinter import messagebox, ttk

import pansh_paths as paths
from pansh_crypt import CryptError
from pansh_keys import MASTER, KeyStore


class KeyDialog:
    def __init__(self, root: tk.Tk, store: KeyStore):
        self.root = root
        self.store = store
        self.keys = {}
        self.status = tk.StringVar()
        root.title("PanshFS 加密设置")
        root.minsize(500, 280)
        root.geometry("580x390")
        root.iconbitmap(str(paths.resource_path("panshfs.ico")))

        body = ttk.Frame(root, padding=14)
        body.pack(fill="both", expand=True)
        upload = ttk.Frame(body)
        upload.pack(fill="x", pady=(0, 10))
        ttk.Label(upload, text="上传密钥").pack(side="left")
        self.upload_key = ttk.Combobox(upload, state="readonly")
        self.upload_key.pack(side="left", fill="x", expand=True, padx=(10, 0))
        self.upload_key.bind("<<ComboboxSelected>>", self._choose_upload_key)
        self.upload_keys = []
        self.tree = ttk.Treeview(body, columns=("name", "kind"), show="headings", selectmode="browse")
        self.tree.heading("name", text="名称")
        self.tree.heading("kind", text="用途")
        self.tree.column("name", minwidth=125, width=210)
        self.tree.column("kind", minwidth=110, width=160)
        self.tree.pack(fill="both", expand=True)

        add_row = ttk.Frame(body)
        add_row.pack(fill="x", pady=(10, 0))
        ttk.Button(add_row, text="新建密钥…", command=lambda: self._add("generate")).pack(side="left")
        ttk.Button(add_row, text="导入密钥…", command=lambda: self._add("import_key")).pack(side="left", padx=6)
        ttk.Button(add_row, text="导入加密分享密码…", command=lambda: self._add("import_share")).pack(side="left")

        action_row = ttk.Frame(body)
        action_row.pack(fill="x", pady=(6, 0))
        self.copy_btn = ttk.Button(action_row, text="复制…", command=self._copy, state="disabled")
        self.copy_btn.pack(side="left")
        self.remove_btn = ttk.Button(action_row, text="移除…", command=self._remove, state="disabled")
        self.remove_btn.pack(side="left", padx=6)
        ttk.Label(body, textvariable=self.status, wraplength=500).pack(fill="x", pady=(8, 0))
        self.tree.bind("<<TreeviewSelect>>", self._selection_changed)
        self._refresh()

    def _refresh(self, selected: str = "") -> None:
        state = self.store.snapshot()
        self.keys = {key.id: key for key in state.keys}
        self.upload_keys = [key for key in state.keys if key.kind == MASTER]
        self.upload_key.configure(values=[key.name for key in self.upload_keys],
                                  state="readonly" if self.upload_keys else "disabled")
        self.upload_key.set(state.upload_key.name if state.upload_key else "请选择上传密钥")
        self.tree.delete(*self.tree.get_children())
        for key in self.keys.values():
            kind = "上传加密和读取解密" if key.kind == MASTER else "读取加密分享"
            self.tree.insert("", "end", iid=key.id, values=(key.name, kind))
        if selected in self.keys:
            self.tree.selection_set(selected)
            self.tree.see(selected)
        self._selection_changed()

    def _choose_upload_key(self, _event=None) -> None:
        index = self.upload_key.current()
        if index < 0:
            return
        key = self.upload_keys[index]
        try:
            self.store.select_upload_key(key.id)
        except (CryptError, sqlite3.Error) as exc:
            messagebox.showerror("保存上传密钥失败", str(exc), parent=self.root)
            self._refresh()
            return
        self.status.set(f"已选择「{key.name}」，托盘中的加密上传开关决定是否使用它。")

    def _selected(self):
        selected = self.tree.selection()
        return self.keys.get(selected[0]) if selected else None

    def _selection_changed(self, _event=None) -> None:
        state = "normal" if self._selected() else "disabled"
        self.copy_btn.configure(state=state)
        self.remove_btn.configure(state=state)

    def _add(self, action: str) -> None:
        window = tk.Toplevel(self.root)
        window.title({"generate": "新建密钥", "import_key": "导入密钥",
                      "import_share": "导入加密分享密码"}[action])
        window.transient(self.root)
        window.resizable(False, False)
        box = ttk.Frame(window, padding=14)
        box.pack(fill="both", expand=True)
        ttk.Label(box, text="名称").pack(anchor="w")
        name = ttk.Entry(box, width=52)
        name.pack(fill="x", pady=(3, 8))
        if action != "generate":
            label = "密钥" if action == "import_key" else "加密分享密码或完整分享信息"
            ttk.Label(box, text=label).pack(anchor="w")
            value = tk.Text(box, width=50, height=4 if action == "import_share" else 2, wrap="char")
            value.pack(fill="x", pady=(3, 8))

        def submit(_event=None):
            try:
                if action == "generate":
                    key = self.store.generate(name.get())
                else:
                    key = getattr(self.store, action)(name.get(), value.get("1.0", "end-1c"))
                self._refresh(key.id)
            except (CryptError, sqlite3.Error) as exc:
                messagebox.showerror("保存失败", str(exc), parent=window)
                return
            window.destroy()
            self.status.set(f"已保存「{key.name}」")
            paths.refresh_explorer()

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
        from share_dialog import copy_to_clipboard

        if copy_to_clipboard(key.export_text(), self.root.winfo_id()):
            self.status.set(f"已复制「{key.name}」")
        else:
            self.status.set("剪贴板暂不可用，请重试")

    def _remove(self) -> None:
        key = self._selected()
        if not key:
            return
        if not messagebox.askyesno("移除密钥", f"从本机移除「{key.name}」？如需继续读取相关文件，请先保存密钥。",
                                   default="no", parent=self.root):
            return
        try:
            self.store.remove(key.id)
            self._refresh()
        except (CryptError, sqlite3.Error) as exc:
            messagebox.showerror("移除失败", str(exc), parent=self.root)
            return
        self.status.set(f"已移除「{key.name}」")
        paths.refresh_explorer()

def main() -> None:
    root = tk.Tk()
    try:
        store = KeyStore()
        try:
            KeyDialog(root, store)
            root.mainloop()
        finally:
            store.close()
    except (CryptError, sqlite3.Error):
        paths.configure_logging("keys").exception("cannot open key store")
        messagebox.showerror("PanshFS 加密设置", "无法打开本机密钥库，请查看 PanshFS 日志。", parent=root)
        root.destroy()
