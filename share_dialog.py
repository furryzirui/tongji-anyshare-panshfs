"""The Explorer share window for AnyShare."""
import argparse
import ctypes
import datetime as dt
import queue
import sqlite3
import subprocess
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import httpx

import pansh_auth
import pansh_crypt as pc
import pansh_paths as paths
import pansh_share as ps
from pansh_api import AuthRequiredError, PanshAPI
from pansh_share_crypt import share_source
from share_contacts import ShareContacts

UNCHANGED = "不更改"
PERMISSIONS = {
    UNCHANGED: (),
    "仅预览": ("display", "preview"),
    "仅下载": ("display", "download"),
    "预览和下载": ("display", "preview", "download"),
    "可编辑": ("display", "preview", "download", "create", "modify"),
    "可管理": ("display", "preview", "download", "create", "modify", "delete"),
}


def error_message(exc):
    if isinstance(exc, AuthRequiredError):
        return "请先从托盘登录 AnyShare"
    if isinstance(exc, FileNotFoundError):
        return "找不到所选文件，或当前账号没有访问权限"
    if isinstance(exc, httpx.HTTPError):
        return "无法连接 AnyShare，请检查网络后重试"
    if isinstance(exc, sqlite3.Error):
        return "无法读取或保存本机的常用用户"
    return str(exc) or "操作失败"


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


class RecipientPicker:
    """Search or browse the directory without leaving the share window."""

    def __init__(self, parent):
        self.parent = parent
        self.api = parent.api
        self.items = {}
        self.loaded = set()
        self.search_generation = 0
        self.win = tk.Toplevel(parent.root)
        self.win.title("添加用户或部门")
        self.win.geometry("590x430")
        self.win.minsize(460, 340)
        self.win.transient(parent.root)
        self.win.grab_set()
        box = ttk.Frame(self.win, padding=12)
        box.pack(fill="both", expand=True)
        self.tabs = ttk.Notebook(box)
        self.tabs.pack(fill="both", expand=True)
        search_tab = ttk.Frame(self.tabs, padding=8)
        self.directory_tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(search_tab, text="搜索")
        self.tabs.add(self.directory_tab, text="部门树")
        self.tabs.bind("<<NotebookTabChanged>>", self._load_directory)
        form = ttk.Frame(search_tab)
        form.pack(fill="x", pady=(0, 6))
        self.query = ttk.Entry(form)
        self.query.pack(side="left", fill="x", expand=True, padx=(0, 7))
        self.query.bind("<Return>", lambda event: self._search())
        ttk.Button(form, text="搜索", command=self._search).pack(side="right")
        self.results = self._tree(search_tab)
        self.directory = self._tree(self.directory_tab)
        self.directory.bind("<<TreeviewOpen>>", self._open_department)
        self.status = ttk.Label(box, wraplength=540)
        self.status.pack(fill="x", pady=(8, 0))
        buttons = ttk.Frame(box)
        buttons.pack(fill="x", pady=(6, 0))
        ttk.Button(buttons, text="添加所选", command=self._add).pack(side="left")
        ttk.Button(buttons, text="关闭", command=self.win.destroy).pack(side="right")
        self.query.focus_set()

    def _tree(self, box):
        row = ttk.Frame(box)
        row.pack(fill="both", expand=True)
        tree = ttk.Treeview(row, columns=("kind", "account"), show="tree headings", selectmode="extended")
        tree.heading("#0", text="名称")
        tree.heading("kind", text="类型")
        tree.heading("account", text="账号 / 部门")
        tree.column("#0", width=240)
        tree.column("kind", width=70, stretch=False)
        tree.column("account", width=160)
        scroll = ttk.Scrollbar(row, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        return tree

    def _search(self):
        keyword = self.query.get().strip()
        if not keyword:
            return
        self.search_generation += 1
        generation = self.search_generation
        self.status.configure(text="正在搜索…")

        def done(items):
            if not self.win.winfo_exists() or generation != self.search_generation:
                return
            for row in self.results.get_children():
                self.items.pop((self.results, row), None)
                self.results.delete(row)
            for person in items:
                self._insert(self.results, "", person)
            self.status.configure(text="请选择要添加的用户或部门" if items else "没有匹配的结果")

        self.parent.submit(lambda: ps.search_recipients(self.api, keyword, exclude_userid=self.parent.user_id), done, self._error)

    def _insert(self, tree, parent, person):
        kind = "用户" if person.accessortype == "user" else "部门"
        row = tree.insert(parent, "end", text=person.name, values=(kind, person.account or person.deppath))
        self.items[(tree, row)] = person
        return row

    def _load_directory(self, _event=None):
        if self.tabs.select() != str(self.directory_tab) or "" in self.loaded:
            return
        self.loaded.add("")
        self.status.configure(text="正在加载部门…")
        self.parent.submit(lambda: ps.department_roots(self.api), lambda rows: self._directory_rows("", (rows, [])),
                           lambda exc: self._directory_error("", exc))

    def _open_department(self, _event=None):
        row = self.directory.focus()
        person = self.items.get((self.directory, row))
        if person is None or person.accessortype != "department" or row in self.loaded:
            return
        self.loaded.add(row)
        self.parent.submit(lambda: ps.department_children(self.api, person.accessorid),
                           lambda values: self._directory_rows(row, values), lambda exc: self._directory_error(row, exc))

    def _directory_rows(self, parent, values):
        if not self.win.winfo_exists():
            return
        self.directory.delete(*self.directory.get_children(parent))
        departments, users = values
        for raw in departments:
            ident = raw.get("depid") or raw.get("id")
            if ident:
                row = self._insert(self.directory, parent, ps.Recipient(ident, "department", raw.get("name") or ident))
                self.directory.insert(row, "end", text="正在加载…")
        for raw in users:
            ident = raw.get("userid") or raw.get("id")
            if ident and ident != self.parent.user_id:
                self._insert(self.directory, parent, ps.Recipient(ident, "user", raw.get("name") or ident,
                                                                 raw.get("account") or raw.get("username") or ""))
        self.status.configure(text="")

    def _directory_error(self, row, exc):
        self.loaded.discard(row)
        self._error(exc)

    def _error(self, exc):
        if self.win.winfo_exists():
            self.status.configure(text=error_message(exc))

    def _add(self):
        tree = self.results if self.tabs.index("current") == 0 else self.directory
        items = [self.items[(tree, row)] for row in tree.selection() if (tree, row) in self.items]
        if not items:
            self.status.configure(text="请选择用户或部门")
            return
        try:
            self.parent.add_contacts(items)
        except sqlite3.Error as exc:
            self._error(exc)
            return
        self.win.destroy()


class ShareDialog:
    def __init__(self, root, initial_path=""):
        self.root = root
        self.api = None
        self.source = None
        self.resolved_path = ""
        self.generation = 0
        self.resolve_timer = None
        self.busy = False
        self.closed = False
        self.contacts = None
        self.people = []
        self.permissions = {}
        self.user_id = ""
        self.last_link = None
        self.link_payload = ""
        self.results = queue.Queue()
        self.capabilities = ps.ShareCapabilities(False, False)
        self.anon_policy = ps.SharePolicy()
        self.real_policy = ps.SharePolicy()
        self.path = tk.StringVar(value=initial_path)
        self.target_text = tk.StringVar()
        self.mode = tk.StringVar(value="anonymous")
        self.expiry = tk.StringVar(value="7")
        self.custom_date = tk.StringVar()
        self.pin = tk.StringVar()
        self.preview = tk.BooleanVar(value=True)
        self.download = tk.BooleanVar(value=True)
        self.upload = tk.BooleanVar(value=False)
        self.status = tk.StringVar(value="正在连接 AnyShare…")
        self.url = tk.StringVar()
        self._build()
        self.path.trace_add("write", self._path_changed)
        self.root.after(70, self._poll)
        self.submit(self._load_account, self._account_ready, self._init_error)

    def _build(self):
        self.root.title("PanshFS 分享")
        self.root.geometry("690x490")
        self.root.minsize(628, 455)
        self.root.iconbitmap(str(paths.resource_path("panshfs.ico")))
        self.root.protocol("WM_DELETE_WINDOW", self._close)
        body = ttk.Frame(self.root, padding=12)
        body.pack(fill="both", expand=True)
        target = ttk.LabelFrame(body, text="分享对象", padding=8)
        target.pack(fill="x")
        target.columnconfigure(0, weight=1)
        self.path_entry = ttk.Entry(target, textvariable=self.path)
        self.path_entry.grid(row=0, column=0, sticky="ew")
        self.path_entry.bind("<Return>", lambda event: self._resolve_path())
        self.file_button = ttk.Button(target, text="选文件…", command=lambda: self._pick(False))
        self.file_button.grid(row=0, column=1, padx=(6, 0))
        self.folder_button = ttk.Button(target, text="选文件夹…", command=lambda: self._pick(True))
        self.folder_button.grid(row=0, column=2, padx=(6, 0))
        ttk.Label(target, textvariable=self.target_text, wraplength=600).grid(row=1, columnspan=3, sticky="w", pady=(6, 0))
        mode_row = ttk.Frame(body)
        mode_row.pack(fill="x", pady=(10, 5))
        self.anon_radio = ttk.Radiobutton(mode_row, text="外部链接", value="anonymous", variable=self.mode, command=self._change_mode)
        self.real_radio = ttk.Radiobutton(mode_row, text="指定用户 / 部门", value="realname", variable=self.mode, command=self._change_mode)
        self.anon_radio.pack(side="left")
        self.real_radio.pack(side="left", padx=15)
        expiry = ttk.Frame(body)
        expiry.pack(fill="x", pady=(3, 8))
        ttk.Label(expiry, text="有效期").pack(side="left", padx=(0, 7))
        self.expiry_buttons = []
        for title, value in (("1 天", "1"), ("7 天", "7"), ("30 天", "30"), ("永久", "permanent"), ("自定义", "custom")):
            radio = ttk.Radiobutton(expiry, text=title, value=value, variable=self.expiry, command=self._update_date)
            radio.pack(side="left", padx=(0, 7))
            self.expiry_buttons.append(radio)
        self.date_entry = ttk.Entry(expiry, textvariable=self.custom_date, width=13)
        self.date_entry.pack(side="left")
        self.date_hint = ttk.Label(expiry, text="YYYY-MM-DD")
        self.options = ttk.Frame(body)
        self.options.pack(fill="both", expand=True)
        self._build_anonymous()
        self._build_recipients()
        result = ttk.Frame(body)
        result.pack(fill="x", pady=(9, 0))
        ttk.Label(result, text="链接").pack(side="left")
        ttk.Entry(result, state="readonly", textvariable=self.url).pack(side="left", fill="x", expand=True, padx=6)
        self.copy_button = ttk.Button(result, text="复制", command=self._copy, state="disabled")
        self.copy_button.pack(side="right")
        ttk.Label(body, textvariable=self.status, wraplength=600).pack(fill="x", pady=(7, 4))
        actions = ttk.Frame(body)
        actions.pack(fill="x")
        self.create_button = ttk.Button(actions, text="生成链接", command=self._create, state="disabled")
        self.create_button.pack(side="left")
        self.retry_button = ttk.Button(actions, text="重新检测", command=self._retry, state="disabled")
        self.retry_button.pack(side="left", padx=6)
        self.settings_button = ttk.Button(actions, text="加密设置…", command=self._open_settings)
        self.settings_button.pack(side="left")
        ttk.Button(actions, text="关闭", command=self._close).pack(side="right")
        self._change_mode()

    def _build_anonymous(self):
        self.anon_box = ttk.LabelFrame(self.options, text="外链权限", padding=8)
        pin_row = ttk.Frame(self.anon_box)
        pin_row.pack(fill="x")
        self.pin_label = ttk.Label(pin_row, text="提取码")
        self.pin_label.pack(side="left")
        validate = (self.root.register(lambda text: not text or text.isascii() and text.isdecimal()), "%P")
        self.pin_entry = ttk.Entry(pin_row, textvariable=self.pin, validate="key", validatecommand=validate, width=17)
        self.pin_entry.pack(side="left", padx=8)
        ttk.Label(pin_row, text="至少 4 位数字").pack(side="left")
        perms = ttk.Frame(self.anon_box)
        perms.pack(fill="x", pady=(10, 2))
        self.preview_box = ttk.Checkbutton(perms, text="预览", variable=self.preview)
        self.download_box = ttk.Checkbutton(perms, text="下载", variable=self.download)
        self.upload_box = ttk.Checkbutton(perms, text="允许上传到文件夹", variable=self.upload)
        for widget in (self.preview_box, self.download_box, self.upload_box):
            widget.pack(side="left", padx=(0, 13))
        self.upload_hint = ttk.Label(self.anon_box)
        self.upload_hint.pack(anchor="w")

    def _build_recipients(self):
        self.real_box = ttk.LabelFrame(self.options, text="常用接收者", padding=8)
        self.real_box.columnconfigure(0, weight=3)
        self.real_box.columnconfigure(1, weight=2)
        self.real_box.rowconfigure(0, weight=1)
        list_row = ttk.Frame(self.real_box)
        list_row.grid(row=0, column=0, sticky="nsew")
        self.people_tree = ttk.Treeview(list_row, columns=("person", "permission"), show="headings", height=4,
                                       selectmode="browse")
        self.people_tree.heading("person", text="用户 / 部门")
        self.people_tree.heading("permission", text="本次权限")
        self.people_tree.column("person", minwidth=95, width=175)
        self.people_tree.column("permission", minwidth=80, width=105)
        scroll = ttk.Scrollbar(list_row, orient="vertical", command=self.people_tree.yview)
        self.people_tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.people_tree.pack(side="left", fill="both", expand=True)
        self.people_tree.bind("<<TreeviewSelect>>", self._show_person)
        details = ttk.Frame(self.real_box, padding=(12, 2, 2, 0))
        details.grid(row=0, column=1, sticky="new")
        self.person_label = ttk.Label(details, text="选择左侧接收者", wraplength=200)
        self.person_label.pack(fill="x", pady=(0, 7))
        self.person_permission = ttk.Combobox(details, state="disabled", width=14)
        self.person_permission.pack(fill="x")
        self.person_permission.bind("<<ComboboxSelected>>", self._change_permission)
        buttons = ttk.Frame(self.real_box)
        buttons.grid(row=1, columnspan=2, sticky="ew", pady=(6, 0))
        self.add_button = ttk.Button(buttons, text="添加用户 / 部门…", command=self._add_dialog)
        self.add_button.pack(side="left")
        self.remove_button = ttk.Button(buttons, text="从常用列表移除", command=self._remove_contact)
        self.remove_button.pack(side="left", padx=6)

    def submit(self, work, done, failed=None):
        def background():
            try:
                self.results.put((done, work(), None))
            except Exception as exc:
                self.results.put((failed or self._error, None, exc))
        threading.Thread(target=background, daemon=True).start()

    def _poll(self):
        if self.closed:
            return
        try:
            while True:
                callback, value, error = self.results.get_nowait()
                callback(error if error is not None else value)
        except queue.Empty:
            pass
        finally:
            if not self.closed:
                self.root.after(70, self._poll)

    def _load_account(self):
        api = PanshAPI()
        try:
            user = ps.current_user(api)
            user_id = user.get("userid") or user.get("account") or pansh_auth.username() or ""
            if not user_id:
                raise ps.ShareError("无法确认当前 AnyShare 账号")
            contacts = ShareContacts(user_id)
            return (api, user_id, contacts, contacts.load(), ps.get_share_capabilities(api),
                    ps.normalize_policy(ps.get_anonymous_config(api), kind="anonymous"),
                    ps.normalize_policy(ps.get_realname_config(api), kind="realname"))
        except Exception:
            api.close()
            raise

    def _account_ready(self, values):
        self.api, self.user_id, self.contacts, self.people, self.capabilities, self.anon_policy, self.real_policy = values
        if not self.capabilities.out_link and self.capabilities.inner_link:
            self.mode.set("realname")
        policy = self.anon_policy if self.mode.get() == "anonymous" else self.real_policy
        days = policy.default_days
        self.expiry.set("permanent" if days is None else str(days) if days in (1, 7, 30) else "7")
        self._refresh_people()
        self._change_mode()
        self._resolve_path()

    def _init_error(self, exc):
        self._error(exc)
        if isinstance(exc, AuthRequiredError) and messagebox.askyesno("AnyShare 登录", "现在登录 AnyShare？", parent=self.root):
            self.submit(lambda: subprocess.run(paths.launch_args("--login"), creationflags=subprocess.CREATE_NO_WINDOW),
                        lambda result: self.submit(self._load_account, self._account_ready, self._error))

    def _pick(self, folder):
        picker = filedialog.askdirectory if folder else filedialog.askopenfilename
        path = picker(initialdir=paths.MOUNT + "\\", parent=self.root)
        if path:
            self.path.set(path)

    def _path_changed(self, *_):
        self.generation += 1
        self.source = None
        self.resolved_path = ""
        self.target_text.set("")
        self.pin.set("")
        self.permissions.clear()
        self._refresh_people()
        self._clear_result()
        self._sync_controls()
        if self.resolve_timer is not None:
            self.root.after_cancel(self.resolve_timer)
        self.resolve_timer = self.root.after(350, self._resolve_path)

    def _resolve_path(self):
        self.resolve_timer = None
        if self.api is None or self.busy:
            return
        path = self.path.get().strip()
        self.generation += 1
        generation = self.generation
        self.source = None
        self._sync_controls()
        if not path:
            self.status.set("请选择要分享的文件或文件夹")
            return
        self.status.set("正在检查文件…")

        def done(source):
            if generation != self.generation:
                return
            self.source, self.resolved_path = source, path
            content = ""
            if source.encrypted:
                content = " · 已解锁" if source.unlocked else " · 已锁定"
            kind = "文件夹" if source.item.is_dir else "文件"
            self.target_text.set(f"{source.item.name}（{kind}）{content}")
            self.status.set("" if source.unlocked else "先在加密设置中添加可用密钥")
            self._sync_controls()

        def failed(exc):
            if generation == self.generation:
                self.target_text.set("")
                self._error(exc)
        self.submit(lambda: share_source(self.api, path), done, failed)

    def _clear_result(self):
        self.last_link = None
        self.link_payload = ""
        self.url.set("")
        self.copy_button.configure(state="disabled")
        self.retry_button.configure(state="disabled")

    def _change_mode(self):
        anonymous = self.mode.get() == "anonymous"
        self.pin.set("")
        active, other = (self.anon_box, self.real_box) if anonymous else (self.real_box, self.anon_box)
        other.pack_forget()
        active.pack(fill="both" if not anonymous else "x", expand=not anonymous)
        self._clear_result()
        self._sync_controls()

    def _update_date(self):
        custom = self.expiry.get() == "custom"
        self.date_entry.configure(state="normal" if custom and not self.busy else "disabled")
        if custom:
            self.date_hint.pack(side="left", padx=6)
        else:
            self.date_hint.pack_forget()

    def _sync_controls(self):
        online = self.api is not None and not self.busy
        for widget in (self.path_entry, self.file_button, self.folder_button, *self.expiry_buttons, self.settings_button):
            widget.configure(state="disabled" if self.busy else "normal")
        self.anon_radio.configure(state="normal" if online and self.capabilities.out_link else "disabled")
        self.real_radio.configure(state="normal" if online and self.capabilities.inner_link else "disabled")
        self.add_button.configure(state="normal" if online and self.contacts else "disabled")
        self.pin_entry.configure(state="normal" if online else "disabled")
        self.pin_label.configure(text="提取码（必填）" if self.anon_policy.must_set_password else "提取码（可选）")
        folder = bool(self.source and self.source.item.is_dir)
        upload_allowed = ps.accepts_permissions(self.anon_policy, ("create",))
        for widget, value, allowed in ((self.preview_box, self.preview, ps.accepts_permissions(self.anon_policy, ("preview",))),
                                       (self.download_box, self.download, ps.accepts_permissions(self.anon_policy, ("download",))),
                                       (self.upload_box, self.upload, folder and upload_allowed)):
            if self.api and not allowed:
                value.set(False)
            widget.configure(state="normal" if online and allowed else "disabled")
        if self.source and not folder:
            hint = "分享文件夹后可启用外部上传"
        elif folder and not upload_allowed:
            hint = "当前共享策略限制外部上传"
        else:
            hint = ""
        self.upload_hint.configure(text=hint)
        allowed = self.capabilities.out_link if self.mode.get() == "anonymous" else self.capabilities.inner_link
        if self.mode.get() == "realname":
            allowed = allowed and any(value != UNCHANGED for value in self.permissions.values())
        can_create = online and allowed and self.source is not None and self.source.unlocked
        self.create_button.configure(state="normal" if can_create else "disabled")
        self._update_date()
        self._show_person()

    def _add_dialog(self):
        if self.api and self.contacts and not self.busy:
            RecipientPicker(self)

    def add_contacts(self, people):
        self.contacts.add(people)
        self.people_tree.selection_remove(*self.people_tree.selection())
        self.people = self.contacts.load()
        self._refresh_people(people[0].identity)
        self._sync_controls()
        self.status.set("已保存到常用列表，请为本次接收者选择权限")

    def _selected_person(self):
        selected = self.people_tree.selection()
        return self.people[int(selected[0])] if selected else None

    def _refresh_people(self, identity=None):
        if identity is None:
            person = self._selected_person()
            identity = person.identity if person else None
        self.people_tree.delete(*self.people_tree.get_children())
        for i, person in enumerate(self.people):
            row = str(i)
            label = person.name or person.account or person.accessorid
            self.people_tree.insert("", "end", iid=row, values=(label, self.permissions.get(person.identity, UNCHANGED)))
            if identity == person.identity:
                self.people_tree.selection_set(row)
                self.people_tree.see(row)
        self._show_person()

    def _show_person(self, _event=None):
        person = self._selected_person()
        can_edit = person is not None and not self.busy
        self.remove_button.configure(state="normal" if can_edit else "disabled")
        if person is None:
            self.person_label.configure(text="选择左侧接收者")
            self.person_permission.set("")
            self.person_permission.configure(state="disabled")
            return
        identity = person.account or person.deppath or ("用户" if person.accessortype == "user" else "部门")
        self.person_label.configure(text=f"{person.name or identity}\n{identity}")
        choices = [name for name, value in PERMISSIONS.items() if ps.accepts_permissions(self.real_policy, value)]
        self.person_permission.configure(values=choices, state="readonly" if can_edit else "disabled")
        self.person_permission.set(self.permissions.get(person.identity, UNCHANGED))

    def _change_permission(self, _event=None):
        person = self._selected_person()
        if person and not self.busy:
            permission = self.person_permission.get()
            self.permissions[person.identity] = permission
            self.people_tree.set(self.people_tree.selection()[0], "permission", permission)
            self._sync_controls()

    def _remove_contact(self):
        person = self._selected_person()
        if not person or self.busy:
            return
        try:
            self.contacts.remove(person)
            self.permissions.pop(person.identity, None)
            self.people_tree.selection_remove(*self.people_tree.selection())
            self.people = self.contacts.load()
            self._refresh_people()
            self._sync_controls()
        except sqlite3.Error as exc:
            self._error(exc)

    def _expiry_args(self):
        choice = self.expiry.get()
        policy = self.anon_policy if self.mode.get() == "anonymous" else self.real_policy
        if choice == "permanent":
            if policy.max_days is not None:
                raise ps.ShareError("当前共享策略有最长有效期")
            return {"permanent": True}
        if choice == "custom":
            try:
                date = dt.date.fromisoformat(self.custom_date.get().strip())
            except ValueError as exc:
                raise ps.ShareError("请输入有效日期，格式 YYYY-MM-DD") from exc
            now = dt.datetime.now()
            when = dt.datetime.combine(date, dt.time(23, 59, 59))
            if when <= now:
                raise ps.ShareError("自定义有效期必须晚于当前时间")
            if policy.max_days is not None and when > now + dt.timedelta(days=policy.max_days):
                raise ps.ShareError(f"当前策略最长允许 {policy.max_days} 天")
            return {"when": when}
        days = int(choice)
        if policy.max_days is not None and days > policy.max_days:
            raise ps.ShareError(f"当前策略最长允许 {policy.max_days} 天")
        return {"days": days}

    def _create(self):
        source = self.source
        if self.busy or source is None or not source.unlocked or self.resolved_path != self.path.get().strip():
            return
        try:
            expiry = self._expiry_args()
            external = self.mode.get() == "anonymous"
            if external:
                if not self.capabilities.out_link:
                    raise ps.ShareError("此账号没有外链分享权限")
                pin = self.pin.get()
                ps.validate_extraction_code(pin)
                if self.anon_policy.must_set_password and not pin:
                    raise ps.ShareError("当前共享策略要求输入提取码")
                preview, download, upload = self.preview.get(), self.download.get(), self.upload.get()
                allow = ps.anonymous_allow(preview=preview, download=download, upload=upload)
                if not allow or not ps.accepts_permissions(self.anon_policy, allow):
                    raise ps.ShareError("请选择当前共享策略允许的权限")
            else:
                pin = ""
                if not self.capabilities.inner_link:
                    raise ps.ShareError("此账号没有实名分享权限")
                grants = [ps.RecipientGrant(person, PERMISSIONS[self.permissions[person.identity]])
                          for person in self.people if self.permissions.get(person.identity, UNCHANGED) != UNCHANGED]
                if not grants or any(not ps.accepts_permissions(self.real_policy, grant.permissions) for grant in grants):
                    raise ps.ShareError("请为本次接收者选择可用权限")
            if any(pin and pin == key.export_text() for key in source.keys):
                raise ps.ShareError("提取码不能与文件的加密密钥相同")
        except ps.ShareError as exc:
            self.status.set(str(exc))
            return
        path = self.resolved_path
        item = source.item
        target = ps.Target(item.docid, item.name, item.is_dir, item.remote)
        self._clear_result()
        self.busy = True
        self._sync_controls()
        self.status.set("正在生成分享链接…")

        def work():
            checked = share_source(self.api, path, required=item)
            if not checked.unlocked:
                raise pc.CryptError("文件有未解锁内容，请添加密钥后重新检查")
            if any(pin and pin == key.export_text() for key in checked.keys):
                raise ps.ShareError("提取码不能与文件的加密密钥相同")
            if external:
                link = ps.create_anonymous(api=self.api, target=target, preview=preview, download=download, upload=upload,
                                           password=pin, **expiry)
            else:
                link = ps.create_realname(api=self.api, target=target, grants=grants, **expiry)
            payload = [link.url] if link.url else []
            if payload and pin:
                payload.append(f"提取码：{pin}")
            if payload:
                payload.extend(f"加密密钥：{key.export_text()}" for key in checked.keys)
            return link, "\n".join(payload)

        self.submit(work, self._created, self._create_error)

    def _created(self, result):
        self.busy = False
        self.pin.set("")
        self._sync_controls()
        link, payload = result
        self.last_link, self.link_payload = link, payload
        self.url.set(link.url or "")
        if link.active:
            self.copy_button.configure(state="normal")
            self._copy()
        else:
            self.status.set(link.message or "链接尚未生效")
            self.retry_button.configure(state="normal" if link.link_id else "disabled")

    def _create_error(self, exc):
        self.pin.set("")
        self._error(exc)
        if isinstance(exc, (pc.CryptError, FileNotFoundError)):
            self.source = None
            self._sync_controls()
            self._resolve_path()

    def _error(self, exc):
        self.busy = False
        self._sync_controls()
        self.status.set(error_message(exc))

    def _retry(self):
        link = self.last_link
        if not link or not link.link_id:
            return
        self.retry_button.configure(state="disabled")
        self.status.set("正在检查链接…")

        def done(active):
            if link is not self.last_link:
                return
            if active:
                self.copy_button.configure(state="normal")
                self._copy()
            else:
                self.status.set("链接暂未生效，请稍后再检查")
                self.retry_button.configure(state="normal")

        def failed(exc):
            if link is self.last_link:
                self.status.set(error_message(exc))
                self.retry_button.configure(state="normal")
        self.submit(lambda: ps.wait_link_active(self.api, link, timeout=8), done, failed)

    def _copy(self):
        if not self.link_payload:
            return
        if copy_to_clipboard(self.link_payload, self.root.winfo_id()):
            label = "链接和凭据" if "\n" in self.link_payload else "链接"
            self.status.set(f"{label}已复制到剪贴板")
        else:
            self.status.set("剪贴板暂不可用，请重试")

    def _open_settings(self):
        self.submit(lambda: subprocess.run(paths.launch_args("--keys", "--mount", paths.MOUNT),
                                           creationflags=subprocess.CREATE_NO_WINDOW), lambda result: self._resolve_path())

    def _close(self):
        if self.busy:
            self.status.set("正在提交，请等待操作结束")
            return
        self.closed = True
        self.link_payload = ""
        self.root.destroy()


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("path", nargs="?", default="")
    parser.add_argument("--source", default="explorer")
    args = parser.parse_args(argv)
    paths.configure_logging("share")
    root = tk.Tk()
    ShareDialog(root, initial_path=args.path)
    root.mainloop()


if __name__ == "__main__":
    main()
