"""Standalone Tk share dialog for PanshFS.

Launched by the tray or by the Explorer context menu. All network calls run on
worker threads and are marshalled back to Tk via a queue, so the dialog never
blocks and never creates Tk outside the main thread.
"""
import argparse
import ctypes
import datetime as dt
import logging
import os
import queue
import subprocess
import threading
import time
import tkinter as tk
from dataclasses import replace
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import httpx

import pansh_auth
import pansh_paths
import pansh_crypt as pc
import pansh_share as ps
import pansh_share_crypt as psc
from pansh_api import AuthRequiredError, PanshAPI
from pansh_file_operations import require_current
from pansh_keys import normalize_key_text, preview_key_text, random_key_text

PERM_TIERS = {
    "仅在线预览": dict(preview=True, download=False, upload=False, delete=False),
    "预览+下载": dict(preview=True, download=True, upload=False, delete=False),
    "可编辑": dict(preview=True, download=True, upload=True, delete=False),
    "可管理（含删除）": dict(preview=True, download=True, upload=True, delete=True),
}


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


class DepartmentPicker:
    """Lazy department/user tree backed by /eacp/v1/department/*."""

    def __init__(self, parent):
        self.parent = parent
        self.win = tk.Toplevel(parent.root)
        self.win.title("选择部门/用户")
        self.win.geometry("640x560")
        self.win.transient(parent.root)
        self.win.grab_set()
        self.items: dict[str, ps.Recipient] = {}
        self.loaded: set[str] = set()

        self.tree = ttk.Treeview(self.win, columns=("type",), show="tree headings",
                                 selectmode="extended")
        self.tree.heading("#0", text="名称")
        self.tree.heading("type", text="类型")
        self.tree.column("#0", width=440)
        self.tree.column("type", width=80)
        self.tree.pack(fill="both", expand=True, padx=10, pady=10)
        self.tree.bind("<<TreeviewOpen>>", self._on_open)

        buttons = ttk.Frame(self.win)
        buttons.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Button(buttons, text="添加所选", command=self._add).pack(side="left")
        ttk.Button(buttons, text="关闭", command=self.win.destroy).pack(side="right")

        parent._submit(ps.department_roots, self._load_roots, self._error)

    def _load_roots(self, deps) -> None:
        for dep in deps:
            depid = dep.get("depid") or dep.get("id")
            if not depid:
                continue
            iid = f"dep:{depid}"
            self.items[iid] = ps.Recipient(depid, "department", dep.get("name") or depid)
            self.tree.insert("", "end", iid=iid, text=self.items[iid].name, values=("部门",))
            self.tree.insert(iid, "end", iid=iid + ":placeholder", text="", values=("",))

    def _on_open(self, _event=None) -> None:
        iid = self.tree.focus()
        if not iid.startswith("dep:") or iid in self.loaded:
            return
        self.loaded.add(iid)
        for child in self.tree.get_children(iid):
            if child.endswith(":placeholder"):
                self.tree.delete(child)
        depid = iid[4:]
        self.parent._submit(
            lambda: ps.department_children(self.parent.api, depid),
            lambda data: self._load_children(iid, data),
            self._error,
        )

    def _load_children(self, iid: str, data) -> None:
        deps, users = data
        for dep in deps:
            depid = dep.get("depid") or dep.get("id")
            if not depid:
                continue
            child = f"dep:{depid}"
            if child in self.items:
                continue
            self.items[child] = ps.Recipient(depid, "department", dep.get("name") or depid)
            self.tree.insert(iid, "end", iid=child, text=self.items[child].name, values=("部门",))
            self.tree.insert(child, "end", iid=child + ":placeholder", text="", values=("",))
        for user in users:
            uid = user.get("userid") or user.get("id")
            if not uid:
                continue
            child = f"user:{uid}"
            if child in self.items:
                continue
            self.items[child] = ps.Recipient(
                uid, "user", user.get("name") or uid,
                account=user.get("account") or user.get("username") or "")
            self.tree.insert(iid, "end", iid=child, text=self.items[child].name, values=("用户",))

    def _add(self) -> None:
        for iid in self.tree.selection():
            recipient = self.items.get(iid)
            if not recipient:
                continue
            key = (recipient.accessortype, recipient.accessorid)
            if any((item.accessortype, item.accessorid) == key for item in self.parent.recipients):
                continue
            self.parent.recipients.append(recipient)
        self.parent._refresh_recipients()
        self.win.destroy()

    def _error(self, exc) -> None:
        self.parent._set_status(str(exc))


class ShareDialog:
    def __init__(self, root: tk.Tk, initial_path: str = "", source: str = "cli"):
        self.root = root
        self.source = source
        self.api: PanshAPI | None = None
        self.target: ps.Target | None = None
        self.anon_policy = ps.SharePolicy()
        self.real_policy = ps.SharePolicy()
        self.caps = ps.ShareCapabilities()
        self.user: dict = {}
        self.recipients: list[ps.Recipient] = []
        self.search_results: list[ps.Recipient] = []
        self._q: queue.Queue = queue.Queue()
        self._search_gen = 0
        self._busy = False
        self._closed = False
        self._pending_link: ps.ShareLink | None = None
        self.encrypted_target = False
        self.share_source: psc.ShareSource | None = None
        self._resolved_path = ""
        self._copied_link_password = ""
        self._copied_share_key = ""
        self.crypto_out_preview = tk.StringVar()
        self.crypto_choices: list[tuple[str, str]] = []
        self.crypto_manual = tk.StringVar()

        self.path_var = tk.StringVar(value=initial_path)
        self.status_var = tk.StringVar(value="正在连接 AnyShare…")
        self.url_var = tk.StringVar()
        self.mode_var = tk.StringVar(value="anonymous")
        self.expiry_var = tk.StringVar(value="7")
        self.custom_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.preview_var = tk.BooleanVar(value=True)
        self.download_var = tk.BooleanVar(value=True)
        self.upload_var = tk.BooleanVar(value=False)
        self.perm_var = tk.StringVar(value="预览+下载")
        self.search_var = tk.StringVar()

        self._build()
        self.root.protocol("WM_DELETE_WINDOW", self._close)
        self.root.after(100, self._poll)
        self._focus()
        self._submit_init()

    # ---------- UI ----------

    def _build(self) -> None:
        root = self.root
        root.title("PanshFS 分享")
        root.geometry("760x820")
        root.minsize(720, 780)
        try:
            root.iconbitmap(str(pansh_paths.resource_path("panshfs.ico")))
        except Exception:
            pass

        main = ttk.Frame(root, padding=12)
        main.pack(fill="both", expand=True)

        path_frame = ttk.LabelFrame(main, text="目标", padding=8)
        path_frame.pack(fill="x")
        ttk.Label(path_frame, text="路径").grid(row=0, column=0, sticky="w")
        self.path_entry = ttk.Entry(path_frame, textvariable=self.path_var)
        self.path_entry.grid(row=0, column=1, sticky="ew", padx=6)
        self.file_btn = ttk.Button(path_frame, text="选文件…", command=self._pick_file)
        self.file_btn.grid(row=0, column=2)
        self.dir_btn = ttk.Button(path_frame, text="选文件夹…", command=self._pick_dir)
        self.dir_btn.grid(row=0, column=3, padx=(6, 0))
        self.target_label = ttk.Label(path_frame, text="", foreground="#555")
        self.target_label.grid(row=1, column=0, columnspan=4, sticky="w", pady=(6, 0))
        path_frame.columnconfigure(1, weight=1)
        self.path_entry.bind("<Return>", lambda _e: self._resolve_path_async())

        mode_frame = ttk.LabelFrame(main, text="可见范围", padding=8)
        mode_frame.pack(fill="x", pady=(8, 0))
        self.anon_radio = ttk.Radiobutton(
            mode_frame, text="共享给任意用户（外部链接）",
            variable=self.mode_var, value="anonymous", command=self._apply_mode)
        self.anon_radio.pack(anchor="w")
        self.real_radio = ttk.Radiobutton(
            mode_frame, text="共享给指定用户（校内）",
            variable=self.mode_var, value="realname", command=self._apply_mode)
        self.real_radio.pack(anchor="w")

        expiry_frame = ttk.LabelFrame(main, text="有效期", padding=8)
        expiry_frame.pack(fill="x", pady=(8, 0))
        for text, value in (("1 天", "1"), ("7 天", "7"), ("30 天", "30"),
                            ("永久", "permanent"), ("自定义", "custom")):
            ttk.Radiobutton(expiry_frame, text=text, variable=self.expiry_var,
                            value=value, command=self._apply_expiry).pack(side="left", padx=(0, 8))
        self.custom_entry = ttk.Entry(expiry_frame, textvariable=self.custom_var, width=18)
        self.custom_entry.pack(side="left", padx=(8, 0))
        self.custom_entry.configure(state="disabled")

        self.options = ttk.Frame(main)
        self.options.pack(fill="both", expand=True, pady=(8, 0))

        # anonymous options
        self.anon_frame = ttk.LabelFrame(self.options, text="匿名链接选项", padding=8)
        self.password_label = ttk.Label(self.anon_frame, text="链接访问密码")
        self.password_label.grid(row=0, column=0, sticky="w")
        self.password_entry = ttk.Entry(self.anon_frame, textvariable=self.password_var, show="*")
        self.password_entry.grid(row=0, column=1, sticky="ew", padx=6)
        self.show_password = ttk.Checkbutton(
            self.anon_frame, text="显示", command=self._toggle_password)
        self.show_password.grid(row=0, column=2, sticky="w")
        perm_frame = ttk.Frame(self.anon_frame)
        perm_frame.grid(row=1, column=0, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Label(perm_frame, text="权限").pack(side="left")
        ttk.Checkbutton(perm_frame, text="预览", variable=self.preview_var).pack(side="left", padx=(8, 0))
        ttk.Checkbutton(perm_frame, text="下载", variable=self.download_var).pack(side="left", padx=(8, 0))
        ttk.Checkbutton(perm_frame, text="上传", variable=self.upload_var).pack(side="left", padx=(8, 0))

        self.crypto_frame = ttk.Frame(self.anon_frame)
        ttk.Label(self.crypto_frame, text="加密分享密钥").grid(row=0, column=0, sticky="w")
        self.crypto_combo = ttk.Combobox(self.crypto_frame, state="readonly")
        self.crypto_combo.grid(row=0, column=1, sticky="ew", padx=(6, 0))
        self.crypto_combo.bind("<<ComboboxSelected>>", self._update_key_input)
        self.crypto_entry = ttk.Entry(self.crypto_frame, textvariable=self.crypto_manual, show="•")
        self.crypto_key_hint = ttk.Label(self.crypto_frame, text="已保存的密钥也可解锁用同一密钥保护的其他文件。",
                                         foreground="#555")
        self.crypto_frame.columnconfigure(1, weight=1)
        self.anon_frame.columnconfigure(1, weight=1)

        # realname options
        self.real_frame = ttk.LabelFrame(self.options, text="指定用户/部门", padding=8)
        search_row = ttk.Frame(self.real_frame)
        search_row.pack(fill="x")
        ttk.Label(search_row, text="搜索").pack(side="left")
        self.search_entry = ttk.Entry(search_row, textvariable=self.search_var)
        self.search_entry.pack(side="left", fill="x", expand=True, padx=6)
        self.search_btn = ttk.Button(search_row, text="搜索", command=self._search)
        self.search_btn.pack(side="left")
        self.dept_btn = ttk.Button(search_row, text="部门树…", command=self._open_departments)
        self.dept_btn.pack(side="left", padx=(6, 0))
        self.search_entry.bind("<Return>", lambda _e: self._search())

        self.search_tree = ttk.Treeview(
            self.real_frame, columns=("name", "type", "extra"),
            show="headings", height=5, selectmode="extended")
        for column, title, width in (("name", "名称", 240), ("type", "类型", 80), ("extra", "账号/部门", 220)):
            self.search_tree.heading(column, text=title)
            self.search_tree.column(column, width=width, anchor="w")
        self.search_tree.pack(fill="both", expand=True, pady=(6, 0))
        self.add_btn = ttk.Button(self.real_frame, text="添加所选", command=self._add_selected)
        self.add_btn.pack(anchor="w", pady=(6, 0))

        perm_row = ttk.Frame(self.real_frame)
        perm_row.pack(fill="x", pady=(6, 0))
        ttk.Label(perm_row, text="权限档").pack(side="left")
        self.perm_combo = ttk.Combobox(
            perm_row, textvariable=self.perm_var, state="readonly",
            values=list(PERM_TIERS.keys()), width=18)
        self.perm_combo.pack(side="left", padx=(6, 0))
        ttk.Label(perm_row, text="（统一应用到所有接收者）", foreground="#666").pack(side="left", padx=(6, 0))

        self.recip_tree = ttk.Treeview(
            self.real_frame, columns=("name", "type", "extra"),
            show="headings", height=4, selectmode="extended")
        for column, title, width in (("name", "名称", 240), ("type", "类型", 80), ("extra", "账号/部门", 220)):
            self.recip_tree.heading(column, text=title)
            self.recip_tree.column(column, width=width, anchor="w")
        self.recip_tree.pack(fill="both", expand=True, pady=(6, 0))
        self.remove_btn = ttk.Button(self.real_frame, text="移除所选", command=self._remove_selected)
        self.remove_btn.pack(anchor="w", pady=(6, 0))

        result_frame = ttk.LabelFrame(main, text="链接", padding=8)
        result_frame.pack(fill="x", pady=(8, 0))
        url_row = ttk.Frame(result_frame)
        url_row.pack(fill="x")
        self.url_entry = ttk.Entry(url_row, textvariable=self.url_var, state="readonly")
        self.url_entry.pack(side="left", fill="x", expand=True)
        self.copy_btn = ttk.Button(url_row, text="复制", command=self._copy_url, state="disabled")
        self.copy_btn.pack(side="left", padx=(6, 0))
        self.crypto_out_frame = ttk.Frame(result_frame)
        ttk.Label(self.crypto_out_frame, text="分享密钥预览").pack(side="left")
        self.crypto_out_entry = ttk.Entry(self.crypto_out_frame, textvariable=self.crypto_out_preview,
                                          state="readonly")
        self.crypto_out_entry.pack(side="left", fill="x", expand=True, padx=(6, 0))

        status_frame = ttk.Frame(main)
        status_frame.pack(fill="x", pady=(8, 0))
        self.status_label = ttk.Label(status_frame, textvariable=self.status_var,
                                      wraplength=620, foreground="#444")
        self.status_label.pack(side="left", fill="x", expand=True)
        self.progress = ttk.Progressbar(status_frame, mode="indeterminate", length=120)
        self.progress.pack(side="right")

        button_frame = ttk.Frame(main)
        button_frame.pack(fill="x", pady=(8, 0))
        self.create_btn = ttk.Button(button_frame, text="创建分享链接", command=self._create)
        self.create_btn.pack(side="left")
        self.retry_btn = ttk.Button(button_frame, text="重新检测", command=self._retry, state="disabled")
        self.retry_btn.pack(side="left", padx=(8, 0))
        ttk.Button(button_frame, text="关闭", command=self._close).pack(side="right")

        self._apply_mode()
        self._apply_expiry()

    def _toggle_password(self) -> None:
        self.password_entry.configure(show="" if self.show_password.instate(["selected"]) else "*")

    def _set_share_keys(self, source: psc.ShareSource) -> None:
        self.crypto_choices = [(key.label(), key.export_text()) for key in source.keys]
        index = -1
        if source.existing_key:
            index = next((i for i, (_, text) in enumerate(self.crypto_choices) if text == source.existing_key), -1)
            if index < 0:
                index = len(self.crypto_choices)
                self.crypto_choices.append((f"原分享密钥  ·  {preview_key_text(source.existing_key)}", source.existing_key))
        generated = len(self.crypto_choices)
        self.crypto_choices.append(("自动生成分享密钥", source.generated_key))
        if source.item.is_dir:
            self.crypto_choices.append(("手动输入…", ""))
        self.crypto_combo.configure(values=[label for label, _ in self.crypto_choices])
        self.crypto_combo.current(index if index >= 0 else generated)
        self.crypto_manual.set("")
        self._update_key_input()

    def _update_key_input(self, _event=None) -> None:
        if self.crypto_combo.get() == "手动输入…":
            self.crypto_entry.grid(row=1, column=1, sticky="ew", padx=(6, 0), pady=(6, 0))
        else:
            self.crypto_entry.grid_remove()
        if self.share_source and 0 <= self.crypto_combo.current() < len(self.share_source.keys):
            self.crypto_key_hint.grid(row=2, column=1, sticky="w", padx=(6, 0), pady=(6, 0))
        else:
            self.crypto_key_hint.grid_remove()

    def _selected_share_key(self) -> str:
        label, value = self.crypto_choices[self.crypto_combo.current()]
        if label == "手动输入…":
            value = self.crypto_manual.get().strip()
        if label == "自动生成分享密钥" and not value:
            value = random_key_text()
        return normalize_key_text(value)

    def _apply_mode(self) -> None:
        if self.encrypted_target and self.mode_var.get() != "anonymous":
            self.mode_var.set("anonymous")
        if self.mode_var.get() == "anonymous":
            self.real_frame.pack_forget()
            self.anon_frame.pack(fill="both", expand=True)
            required = self.anon_policy.must_set_password
            self.password_label.configure(text="链接访问密码（必填）" if required else "链接访问密码")
            if self.encrypted_target:
                self.crypto_frame.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(8, 0))
            else:
                self.crypto_frame.grid_remove()
            button_text = "创建加密分享链接" if self.encrypted_target else "创建匿名链接"
            self.create_btn.configure(text=button_text)
        else:
            self.anon_frame.pack_forget()
            self.real_frame.pack(fill="both", expand=True)
            self.create_btn.configure(text="创建实名分享")

    def _apply_expiry(self) -> None:
        state = "normal" if self.expiry_var.get() == "custom" else "disabled"
        self.custom_entry.configure(state=state)

    # ---------- focus ----------

    def _focus(self) -> None:
        self.root.deiconify()
        self.root.lift()
        self.root.attributes("-topmost", True)
        self.root.after(300, lambda: self.root.attributes("-topmost", False))
        for delay in (50, 150, 400, 900):
            self.root.after(delay, self._focus_entry)

    def _focus_entry(self) -> None:
        try:
            self.root.focus_force()
            self.path_entry.focus_set()
            self.path_entry.select_range(0, "end")
            self.path_entry.icursor("end")
        except Exception:
            pass

    # ---------- worker plumbing ----------

    def _submit(self, work, on_ok, on_err=None) -> None:
        def run() -> None:
            try:
                result = work()
            except BaseException as exc:  # noqa: BLE001
                self._q.put(("err", exc, on_err))
            else:
                self._q.put(("ok", result, on_ok))
        threading.Thread(target=run, daemon=True).start()

    def _poll(self) -> None:
        if self._closed:
            return
        try:
            while True:
                kind, payload, callback = self._q.get_nowait()
                if kind == "err":
                    logging.error("worker error: %r", payload)
                    if callback:
                        try:
                            callback(payload)
                        except Exception:
                            logging.exception("error callback failed")
                    else:
                        self._on_error(payload)
                elif callback:
                    try:
                        callback(payload)
                    except Exception:
                        logging.exception("callback failed")
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    # ---------- init ----------

    def _submit_init(self) -> None:
        self._set_status("正在连接 AnyShare…")
        self._submit(self._init_work, self._on_init_ok, self._on_init_error)

    def _init_work(self):
        api = PanshAPI()
        anon = ps.get_anonymous_config(api)
        real = ps.get_realname_config(api)
        caps = ps.get_share_capabilities(api)
        user = ps.current_user(api)
        return api, anon, real, caps, user

    def _on_init_ok(self, result) -> None:
        self._busy = False
        self.progress.stop()
        self.api, anon, real, caps, user = result
        self.anon_policy = ps.normalize_policy(anon, kind="anonymous")
        self.real_policy = ps.normalize_policy(real, kind="realname")
        self.caps = caps
        self.user = user

        if not caps.out_link:
            self.anon_radio.state(["disabled"])
        if not caps.inner_link:
            self.real_radio.state(["disabled"])
        if not caps.out_link and not caps.inner_link:
            self._set_status("当前账号没有分享权限")
            self.create_btn.configure(state="disabled")
            return

        if self.mode_var.get() == "anonymous" and not caps.out_link:
            self.mode_var.set("realname")
        if self.mode_var.get() == "realname" and not caps.inner_link:
            self.mode_var.set("anonymous")
        self._apply_mode()

        policy = self.anon_policy if self.mode_var.get() == "anonymous" else self.real_policy
        if policy.max_days is not None and policy.max_days < 7:
            self.expiry_var.set(str(policy.max_days) if policy.max_days in (1, 7, 30) else "custom")
        else:
            self.expiry_var.set("7")
        self._apply_expiry()
        self._set_status("就绪")
        self._enable_controls(True)
        if self.path_var.get().strip():
            self._resolve_path_async()

    def _on_init_error(self, exc) -> None:
        self._busy = False
        self.progress.stop()
        if isinstance(exc, AuthRequiredError):
            self._set_status("需要登录 AnyShare")
            if messagebox.askyesno("PanshFS", "需要登录同济 AnyShare，是否现在登录？"):
                self._busy = True
                self._enable_controls(False)
                self.progress.start(12)
                self._submit(self._login_work, lambda _result: self._submit_init(), self._on_error)
            else:
                self.create_btn.configure(state="disabled")
            return
        logging.error("init failed: %r", exc)
        self._set_status(f"无法连接 AnyShare：{exc}")
        self.create_btn.configure(state="disabled")

    def _login_work(self):
        pansh_paths.ensure_dirs()
        with open(pansh_paths.LOG_DIR / "login-console.log", "ab") as out:
            proc = subprocess.Popen(
                pansh_paths.launch_args("--login"),
                cwd=str(pansh_paths.DATA_DIR),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                stdout=out,
                stderr=out,
            )
        proc.wait()
        if not pansh_auth.is_valid():
            raise AuthRequiredError("未完成登录")
        return True

    # ---------- path ----------

    def _pick_file(self) -> None:
        try:
            path = filedialog.askopenfilename(initialdir=ps.MOUNT + "\\", title="选择 P: 盘文件")
        except Exception:
            path = filedialog.askopenfilename(title="选择文件")
        if path:
            self._set_path(path)

    def _pick_dir(self) -> None:
        try:
            path = filedialog.askdirectory(initialdir=ps.MOUNT + "\\", title="选择 P: 盘文件夹")
        except Exception:
            path = filedialog.askdirectory(title="选择文件夹")
        if path:
            self._set_path(path)

    def _set_path(self, path: str) -> None:
        drive = os.path.splitdrive(path)[0].upper()
        if drive and drive != ps.MOUNT.upper():
            self._set_status(f"只支持 {ps.MOUNT} 盘里的文件/文件夹")
            return
        self.path_var.set(path)
        self._resolve_path_async()

    def _resolve_path_async(self) -> None:
        path = self.path_var.get().strip()
        if not path:
            return
        if not self.api:
            self._set_status("正在连接 AnyShare…")
            return
        def resolve():
            return psc.share_source(self.api, path)

        def on_target(result):
            if self.path_var.get().strip() == path:
                self._resolved_path = path
                self._on_target(result)

        def on_error(exc):
            if self.path_var.get().strip() == path:
                self._resolved_path = ""
                self._on_path_error(exc)

        self._submit(resolve, on_target, on_error)

    def _on_target(self, source: psc.ShareSource) -> None:
        self.share_source = source
        item = source.item
        self.target = ps.Target(item.docid, item.name, item.is_dir, item.remote)
        self.encrypted_target = source.encrypted
        self.real_radio.state(["disabled"] if source.encrypted or not self.caps.inner_link else ["!disabled"])
        if source.encrypted:
            self.mode_var.set("anonymous")
            self._set_share_keys(source)
        kind = "文件夹" if item.is_dir else "文件"
        label = f"{item.name}（{kind}）"
        if source.encrypted:
            label += " · 含加密文件" if item.is_dir else " · 已加密"
        self.target_label.configure(text=label)
        self._apply_mode()
        self._set_status("就绪" if source.unlocked else "请先在加密设置中导入此文件的解密密钥")

    def _on_path_error(self, exc) -> None:
        self.target = None
        self.encrypted_target = False
        self.share_source = None
        try:
            self.crypto_frame.grid_remove()
        except Exception:
            pass
        self.target_label.configure(text="")
        if isinstance(exc, (ps.ShareError, pc.CryptError)):
            self._set_status(str(exc))
        else:
            self._set_status(f"路径解析失败：{exc}")

    # ---------- search / recipients ----------

    def _open_departments(self) -> None:
        if not self.api:
            self._set_status("正在连接 AnyShare…")
            return
        DepartmentPicker(self)

    def _search(self) -> None:
        keyword = self.search_var.get().strip()
        if not keyword or not self.api:
            return
        self._search_gen += 1
        generation = self._search_gen
        self._set_status("搜索中…")
        self._submit(lambda: ps.search_recipients(self.api, keyword),
                     lambda results: self._on_search(results, generation),
                     self._on_error)

    def _on_search(self, results, generation: int) -> None:
        if generation != self._search_gen:
            return
        self.search_results = results
        self.search_tree.delete(*self.search_tree.get_children())
        for index, recipient in enumerate(results):
            kind = {"user": "用户", "department": "部门"}.get(recipient.accessortype, recipient.accessortype)
            extra = recipient.account or recipient.deppath or ""
            self.search_tree.insert("", "end", iid=str(index),
                                    values=(recipient.name, kind, extra))
        self._set_status(f"找到 {len(results)} 项")

    def _add_selected(self) -> None:
        for iid in self.search_tree.selection():
            recipient = self.search_results[int(iid)]
            key = (recipient.accessortype, recipient.accessorid)
            if any((item.accessortype, item.accessorid) == key for item in self.recipients):
                continue
            self.recipients.append(recipient)
        self._refresh_recipients()

    def _remove_selected(self) -> None:
        indices = sorted((int(iid) for iid in self.recip_tree.selection()), reverse=True)
        for index in indices:
            del self.recipients[index]
        self._refresh_recipients()

    def _refresh_recipients(self) -> None:
        self.recip_tree.delete(*self.recip_tree.get_children())
        for index, recipient in enumerate(self.recipients):
            kind = {"user": "用户", "department": "部门"}.get(recipient.accessortype, recipient.accessortype)
            extra = recipient.account or recipient.deppath or ""
            self.recip_tree.insert("", "end", iid=str(index),
                                   values=(recipient.name, kind, extra))
        self._set_status(f"已选 {len(self.recipients)} 个接收者")

    # ---------- create ----------

    def _expiry_args(self) -> dict | None:
        value = self.expiry_var.get()
        policy = self.anon_policy if self.mode_var.get() == "anonymous" else self.real_policy
        if value == "permanent":
            return {"days": None, "permanent": True, "when": None}
        if value == "custom":
            text = self.custom_var.get().strip()
            for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d", "%Y/%m/%d"):
                try:
                    when = dt.datetime.strptime(text, fmt).astimezone()
                except ValueError:
                    continue
                if when <= dt.datetime.now().astimezone():
                    self._set_status("自定义时间必须晚于现在")
                    return None
                if policy.max_days is not None:
                    if (when - dt.datetime.now().astimezone()).days > policy.max_days:
                        self._set_status(f"该策略最长只能设置 {policy.max_days} 天")
                        return None
                return {"days": None, "permanent": False, "when": when}
            self._set_status("自定义时间格式：YYYY-MM-DD 或 YYYY-MM-DD HH:MM")
            return None
        days = int(value)
        if policy.max_days is not None and days > policy.max_days:
            self._set_status(f"该策略最长只能设置 {policy.max_days} 天")
            return None
        return {"days": days, "permanent": False, "when": None}

    def _create(self) -> None:
        if self._busy:
            return
        if not self.api:
            self._set_status("正在连接 AnyShare…")
            return
        path = self.path_var.get().strip()
        if not path:
            self._set_status("请先选择文件或文件夹")
            self.path_entry.focus_set()
            return
        if self._resolved_path != path or self.target is None:
            self._resolve_path_async()
            return
        if self.encrypted_target:
            if not self.caps.out_link:
                self._set_status("当前账号没有匿名分享权限")
                return
            if not self.share_source.unlocked:
                self._set_status("请先在加密设置中导入解密密钥，再按 Enter 重新检查路径")
                return
            if not (self.preview_var.get() or self.download_var.get()):
                self._set_status("至少选择预览或下载权限")
                return
            try:
                share_key = self._selected_share_key()
            except pc.CryptError as exc:
                self._set_status(str(exc))
                return
            expiry = self._expiry_args()
            if expiry is None:
                return
            preview = self.preview_var.get()
            download = self.download_var.get()
            upload = self.upload_var.get()
            link_password = self.password_var.get().strip()
            if self.anon_policy.must_set_password and not link_password:
                self._set_status("该策略要求设置链接访问密码")
                self.password_entry.focus_set()
                return
            if link_password and link_password == share_key:
                self._set_status("请为链接访问和加密分享设置不同的密码")
                self.crypto_entry.focus_set()
                return
            source = self.share_source.item
            target = self.target
            self._submit_encrypted_share(path, source, target, share_key, expiry,
                                         preview, download, upload, link_password)
            return
        mode = self.mode_var.get()
        if mode == "anonymous":
            if not (self.preview_var.get() or self.download_var.get() or self.upload_var.get()):
                self._set_status("至少选择一项权限")
                return
            if self.anon_policy.must_set_password and not self.password_var.get().strip():
                self._set_status("该策略要求设置密码")
                self.password_entry.focus_set()
                return
        else:
            if not self.recipients:
                self._set_status("请先添加至少一个用户或部门")
                return
        expiry = self._expiry_args()
        if expiry is None:
            return

        self._busy = True
        self._enable_controls(False)
        self.progress.start(12)
        self._set_status("正在创建…")

        if mode == "anonymous":
            preview = self.preview_var.get()
            download = self.download_var.get()
            upload = self.upload_var.get()
            link_password = self.password_var.get().strip()
            work = lambda: ps.create_anonymous(  # noqa: E731
                path,
                preview=preview,
                download=download,
                upload=upload,
                password=link_password,
                api=self.api,
                **expiry,
            )
        else:
            link_password = ""
            tier = PERM_TIERS[self.perm_var.get()]
            work = lambda: ps.create_realname(  # noqa: E731
                path,
                recipients=list(self.recipients),
                api=self.api,
                **tier,
                **expiry,
            )
        item = self.share_source.item

        def create_plain_share():
            require_current(self.api, item)
            return work()

        self._submit(create_plain_share, lambda link: self._on_created(link, link_password), self._on_error)

    def _submit_encrypted_share(self, path, source, target, share_key, expiry,
                                preview, download, upload, link_password, *, replace_slot=False):
        self._busy = True
        self._enable_controls(False)
        self.progress.start(12)
        self._set_status("正在准备加密分享…")

        def work():
            return psc.prepare_encrypted_share(self.api, path, source, share_key, replace_slot=replace_slot)

        def prepared(item):
            if item != source:
                self.share_source = replace(self.share_source, item=item, existing_key=share_key)
                self._set_share_keys(self.share_source)
            self._submit(lambda: ps.create_anonymous(target=target, preview=preview, download=download,
                                                     upload=upload, password=link_password, api=self.api, **expiry),
                         lambda link: self._on_created(link, link_password, share_key), self._on_error)

        def on_error(exc):
            if isinstance(exc, psc.ExistingShareKey):
                self._busy = False
                self.progress.stop()
                self._enable_controls(True)
                if messagebox.askyesno("更换分享密钥", str(exc), default="no", parent=self.root):
                    self._submit_encrypted_share(path, source, target, share_key, expiry, preview, download,
                                                 upload, link_password, replace_slot=True)
                else:
                    self._set_status("请选择要使用的分享密钥")
                return
            self._on_error(exc)

        self._submit(work, prepared, on_error)

    def _clipboard_text(self) -> str:
        url = self.url_var.get().strip()
        if not url:
            return ""
        lines = [url]
        if self._copied_link_password:
            lines.append(f"链接访问密码：{self._copied_link_password}")
        if self._copied_share_key:
            lines.append(f"加密分享密钥：{self._copied_share_key}")
        return "\n".join(lines)

    def _on_created(self, link: ps.ShareLink, link_password: str = "", crypto_password: str = "") -> None:
        self._busy = False
        self.progress.stop()
        self._enable_controls(True)
        self._pending_link = link
        self._copied_link_password = link_password
        self._copied_share_key = crypto_password
        self.crypto_out_preview.set(preview_key_text(crypto_password) if crypto_password else "")
        if crypto_password:
            self.crypto_out_frame.pack(fill="x", pady=(6, 0))
        else:
            self.crypto_out_frame.pack_forget()
        if link.target:
            self.target = link.target
            kind = "文件夹" if link.target.is_dir else "文件"
            self.target_label.configure(text=f"{link.target.name}（{kind}）")

        if link.pending_approval:
            self.url_var.set("")
            self.copy_btn.configure(state="disabled")
            self.retry_btn.configure(state="disabled")
            self._set_status(link.message or "已提交分享申请，需管理员审批后生效")
            return

        self.url_var.set(link.url or "")
        if link.active:
            self.copy_btn.configure(state="normal")
            self.retry_btn.configure(state="disabled")
            self._copy_url()
        else:
            self.copy_btn.configure(state="disabled")
            self.retry_btn.configure(state="normal")
            self._set_status(link.message or "链接已创建，但尚未确认生效")

    def _retry(self) -> None:
        if not self._pending_link or not self._pending_link.link_id or not self.api:
            return
        self._set_status("正在重新检测…")
        link = self._pending_link
        self._submit(lambda: ps.wait_link_active(self.api, link, timeout=30),
                     lambda active: self._on_retry(link, active), self._on_error)

    def _on_retry(self, link: ps.ShareLink, active: bool) -> None:
        if self._pending_link is not link:
            return
        if active:
            link.active = True
            self.copy_btn.configure(state="normal")
            self.retry_btn.configure(state="disabled")
            self._copy_url()
        else:
            self._set_status("仍未生效，请稍后再试或到网页版查看")

    def _on_error(self, exc) -> None:
        self._busy = False
        self.progress.stop()
        self._enable_controls(True)
        if isinstance(exc, AuthRequiredError):
            message = "登录已失效，请重新登录"
        elif isinstance(exc, (ps.ShareError, pc.CryptError)):
            message = str(exc)
        elif isinstance(exc, FileNotFoundError):
            message = "路径不存在或无权限"
        elif isinstance(exc, (httpx.TimeoutException, httpx.ConnectError)):
            message = "网络错误或登录已过期，请重试"
        else:
            logging.error("share failed: %r", exc,
                          exc_info=(type(exc), exc, exc.__traceback__))
            message = f"操作失败：{exc}"
        self._set_status(message)

    # ---------- misc ----------

    def _copy_url(self) -> None:
        text = self._clipboard_text()
        if not text:
            return
        try:
            copied = copy_to_clipboard(text, self.root.winfo_id())
        except Exception:
            logging.exception("clipboard copy failed")
            copied = False
        if not copied:
            try:
                self.root.clipboard_clear()
                self.root.clipboard_append(text)
                self.root.update()
                copied = True
            except Exception:
                copied = False
        if copied:
            includes_password = self._copied_link_password or self._copied_share_key
            label = "链接和凭据" if includes_password else "链接"
            self._set_status(f"{label}已复制到剪贴板")
        else:
            self._set_status("复制失败，请手动选择复制")

    def _set_status(self, text: str) -> None:
        self.status_var.set(text)
        try:
            self.root.update_idletasks()
        except Exception:
            pass

    def _enable_controls(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        for widget in (self.path_entry, self.file_btn, self.dir_btn,
                       self.search_entry, self.search_btn, self.dept_btn,
                       self.add_btn, self.remove_btn, self.create_btn):
            try:
                widget.configure(state=state)
            except Exception:
                pass
        try:
            self.perm_combo.configure(state="readonly" if enabled else "disabled")
            self.crypto_combo.configure(state="readonly" if enabled else "disabled")
            self.crypto_entry.configure(state=state)
        except Exception:
            pass

    def _close(self) -> None:
        self._closed = True
        try:
            self.root.destroy()
        except Exception:
            pass


def main(argv=None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", nargs="?", default="")
    parser.add_argument("--source", default="cli")
    args = parser.parse_args(argv)

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

    pansh_paths.ensure_dirs()
    logging.basicConfig(
        filename=str(pansh_paths.LOG_DIR / "share.log"),
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        force=True,
    )

    root = tk.Tk()

    def report_callback_exception(exc, value, tb):
        logging.error("Tk callback error", exc_info=(exc, value, tb))
        try:
            messagebox.showerror("PanshFS 分享", f"界面错误：{value}")
        except Exception:
            pass

    root.report_callback_exception = report_callback_exception
    ShareDialog(root, initial_path=args.path, source=args.source)
    root.mainloop()


if __name__ == "__main__":
    main()
