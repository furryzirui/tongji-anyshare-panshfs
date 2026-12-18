"""Standalone Tk dialog: resolve an AnyShare share link and download it.

Launched from the tray (解析分享链接…) or `PanshFS.exe --link-dl [url]`.
All network work runs in worker threads and reports back through a queue.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import queue
import tempfile
import threading
import time
import tkinter as tk
from functools import partial
import uuid
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import pansh_crypt as pc
import pansh_paths
import pansh_link as pl
import pansh_notify
import pansh_share_crypt as psc
from pansh_manifests import is_manifest

from .window import create_root, follow_width, pixels, size_window

CHECKED = "☑"
UNCHECKED = "☐"


def _settings_path() -> Path:
    return pansh_paths.DATA_DIR / "link_dl.json"


def _load_last_dir() -> str:
    try:
        data = json.loads(_settings_path().read_text(encoding="utf-8"))
        value = data.get("last_dir") or ""
        if value and Path(value).exists():
            return value
    except Exception:
        pass
    return str(pansh_paths.DOWNLOAD_DIR)


def _save_last_dir(path: str) -> None:
    try:
        pansh_paths.DATA_DIR.mkdir(parents=True, exist_ok=True)
        _settings_path().write_text(json.dumps({"last_dir": path}, ensure_ascii=False),
                                    encoding="utf-8")
    except Exception:
        logging.exception("save link_dl settings failed")


def _clipboard_text(root: tk.Misc | None = None) -> str:
    if root is not None:
        try:
            return str(root.clipboard_get()).strip()
        except Exception:
            pass
    try:
        u32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        CF_UNICODETEXT = 13
        u32.OpenClipboard.restype = ctypes.c_bool
        u32.GetClipboardData.restype = ctypes.c_void_p
        k32.GlobalLock.argtypes = [ctypes.c_void_p]
        k32.GlobalLock.restype = ctypes.c_void_p
        k32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        if not u32.OpenClipboard(None):
            return ""
        try:
            handle = u32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return ""
            ptr = k32.GlobalLock(handle)
            try:
                return ctypes.wstring_at(ptr).strip()
            finally:
                k32.GlobalUnlock(handle)
        finally:
            u32.CloseClipboard()
    except Exception:
        return ""


class LinkDownloadDialog:
    def __init__(self, root: tk.Tk, initial_url: str = ""):
        self.root = root
        self._q: queue.Queue = queue.Queue()
        self._closed = False
        self._busy = False
        self._session: pl.LinkSession | None = None
        self._info: pl.LinkInfo | None = None
        self._items: list[pl.LinkItem] = []
        self._selected: set[int] = set()
        self._parse_gen = 0
        self._cancel: threading.Event | None = None
        self._downloading = False
        self._last_dir = _load_last_dir()
        self._saved_dir: str | None = None
        self._speed_t0 = 0.0
        self._speed_b0 = 0
        self._speed_text = ""

        self.url_var = tk.StringVar(value=initial_url)
        self.password_var = tk.StringVar()
        self.crypto_var = tk.StringVar()
        self._share_pw = ""
        self._encrypted_kind = ""
        self._manifest: dict | None = None
        self._manifest_entries: dict[str, dict] = {}
        self._cipher_by_rel: dict[str, pl.LinkItem] = {}
        self._single_share: dict | None = None
        self.status_var = tk.StringVar(value="粘贴 AnyShare 分享链接后点击“解析”")
        self.info_var = tk.StringVar(value="")
        self.dest_var = tk.StringVar(value=self._last_dir)
        self.conflict_var = tk.StringVar(value="自动改名")
        self.progress_var = tk.DoubleVar(value=0.0)

        self._build()
        self._notify_hide_job = None
        self._dl_started = 0.0
        self._notifier = None
        try:
            self._notifier = pansh_notify.Notifier(
                self.root.winfo_id(), str(pansh_paths.resource_path("panshfs.ico")))
        except Exception:
            logging.exception("notifier init failed")
        self.root.protocol("WM_DELETE_WINDOW", self._close)
        self.root.after(100, self._poll)
        self._prefill_clipboard()
        self.root.after(300, self._focus)

    # ---------- UI ----------

    def _build(self) -> None:
        px = partial(pixels, self.root)
        root = self.root
        root.title("PanshFS 分享链接下载")
        main = ttk.Frame(root, padding=px(12))
        main.pack(fill="both", expand=True)

        top = ttk.LabelFrame(main, text="分享链接", padding=px(8))
        top.pack(fill="x")
        top.columnconfigure(1, weight=1)

        ttk.Label(top, text="链接").grid(row=0, column=0, sticky="w")
        self.url_entry = ttk.Entry(top, textvariable=self.url_var)
        self.url_entry.grid(row=0, column=1, sticky="ew", padx=px(6))
        self.paste_btn = ttk.Button(top, text="从剪贴板", command=self._paste_clipboard)
        self.paste_btn.grid(row=0, column=2, sticky="w")

        self.password_label = ttk.Label(top, text="访问密码")
        self.password_entry = ttk.Entry(top, textvariable=self.password_var, show="*")
        self.password_label.grid(row=1, column=0, sticky="w", pady=(px(6), 0))
        self.password_entry.grid(row=1, column=1, sticky="ew", padx=px(6), pady=(px(6), 0))
        self.password_label.grid_remove()
        self.password_entry.grid_remove()

        self.crypto_label = ttk.Label(top, text="加密分享密码")
        self.crypto_entry = ttk.Entry(top, textvariable=self.crypto_var, show="*")
        self.crypto_label.grid(row=2, column=0, sticky="w", pady=(px(6), 0))
        self.crypto_entry.grid(row=2, column=1, sticky="ew", padx=px(6), pady=(px(6), 0))
        self.crypto_label.grid_remove()
        self.crypto_entry.grid_remove()

        self.parse_btn = ttk.Button(top, text="解析", command=self._parse)
        self.parse_btn.grid(row=0, column=3, rowspan=3, sticky="ns", padx=(px(6), 0))

        self.info_label = ttk.Label(main, textvariable=self.info_var)
        follow_width(self.info_label, px(760))
        self.info_label.pack(fill="x", pady=(px(8), px(4)))

        fixed = ttk.Frame(main)
        fixed.pack(side="bottom", fill="x")
        files = ttk.LabelFrame(main, text="文件", padding=px(8))
        files.pack(fill="both", expand=True)
        files.rowconfigure(0, weight=1)
        files.columnconfigure(0, weight=1)

        self.tree = ttk.Treeview(files, columns=("name", "size", "sel"),
                                 show="headings", selectmode="browse", height=8)
        self.tree.heading("name", text="文件")
        self.tree.heading("size", text="大小")
        self.tree.heading("sel", text="选择")
        self.tree.column("name", width=px(500), anchor="w")
        self.tree.column("size", width=px(110), anchor="e")
        self.tree.column("sel", width=px(60), anchor="center")
        self.tree.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(files, orient="vertical", command=self.tree.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.bind("<Button-1>", self._on_tree_click)

        btns = ttk.Frame(files)
        btns.grid(row=1, column=0, columnspan=2, sticky="w", pady=(px(6), 0))
        ttk.Button(btns, text="全选", command=lambda: self._set_all(True)).pack(side="left")
        ttk.Button(btns, text="全不选", command=lambda: self._set_all(False)).pack(side="left", padx=px(6))

        dest = ttk.LabelFrame(fixed, text="保存到", padding=px(8))
        dest.pack(fill="x", pady=(px(8), 0))
        dest.columnconfigure(0, weight=1)
        ttk.Entry(dest, textvariable=self.dest_var).grid(row=0, column=0, sticky="ew")
        ttk.Button(dest, text="浏览…", command=self._browse).grid(row=0, column=1, padx=(px(6), 0))
        ttk.Label(dest, text="重名时").grid(row=1, column=0, sticky="w", pady=(px(6), 0))
        ttk.Combobox(dest, textvariable=self.conflict_var, state="readonly", width=12,
                     values=("自动改名", "覆盖", "跳过")).grid(row=1, column=0, sticky="w", pady=(px(6), 0), padx=(px(70), 0))

        prog = ttk.Frame(fixed)
        prog.pack(fill="x", pady=(px(10), 0))
        self.progress = ttk.Progressbar(prog, variable=self.progress_var, maximum=1000)
        self.progress.pack(fill="x")
        self.status_label = ttk.Label(prog, textvariable=self.status_var)
        follow_width(self.status_label, px(760))
        self.status_label.pack(fill="x", pady=(px(4), 0))

        bottom = ttk.Frame(fixed)
        bottom.pack(fill="x", pady=(px(10), 0))
        self.start_btn = ttk.Button(bottom, text="开始下载", command=self._start)
        self.start_btn.pack(side="left")
        self.cancel_btn = ttk.Button(bottom, text="取消", command=self._cancel_download,
                                     state="disabled")
        self.cancel_btn.pack(side="left", padx=px(6))
        self.open_btn = ttk.Button(bottom, text="打开文件夹", command=self._open_folder,
                                   state="disabled")
        self.open_btn.pack(side="right")
        size_window(root, size=(820, 680), minimum=(720, 480))

    def _prefill_clipboard(self) -> None:
        if self.url_var.get().strip():
            return
        text = _clipboard_text(self.root)
        if text and "yunpan.tongji.edu.cn/link/" in text:
            self.url_var.set(text.split()[0])

    def _paste_clipboard(self) -> None:
        text = _clipboard_text(self.root)
        if text:
            self.url_var.set(text.split()[0])

    def _focus(self) -> None:
        try:
            self.root.focus_force()
            self.url_entry.focus_set()
            self.url_entry.select_range(0, "end")
            self.url_entry.icursor("end")
        except Exception:
            pass

    def _on_tree_click(self, event) -> None:
        row = self.tree.identify_row(event.y)
        if not row:
            return
        col = self.tree.identify_column(event.x)
        if col != "#3":
            return
        try:
            idx = int(row)
        except ValueError:
            return
        if idx in self._selected:
            self._selected.discard(idx)
        else:
            self._selected.add(idx)
        self._refresh_marks()
        self._update_start_state()

    # ---------- worker plumbing ----------

    def _put(self, kind: str, payload=None) -> None:
        self._q.put((kind, payload))

    def _poll(self) -> None:
        if self._closed:
            return
        try:
            while True:
                kind, payload = self._q.get_nowait()
                try:
                    self._dispatch(kind, payload)
                except Exception:
                    logging.exception("dispatch %s failed", kind)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _dispatch(self, kind: str, payload) -> None:
        if kind == "status":
            self.status_var.set(str(payload))
        elif kind == "info":
            self._on_info(payload)
        elif kind == "parsed":
            self._on_parsed(*payload)
        elif kind == "parse_error":
            self._on_parse_error(payload)
        elif kind == "progress":
            self._on_progress(*payload)
        elif kind == "finished":
            self._on_finished(*payload)
        elif kind == "failed":
            self._on_failed(payload)

    def _submit(self, work) -> None:
        threading.Thread(target=work, daemon=True).start()

    # ---------- notifications ----------

    def _notify(self, title: str, message: str, *, level: str = "info",
                timeout_ms: int = 5000) -> None:
        if not self._notifier:
            return
        try:
            self._notifier.notify(title, message, level=level, timeout_ms=timeout_ms)
            if self._notify_hide_job:
                try:
                    self.root.after_cancel(self._notify_hide_job)
                except Exception:
                    pass
            self._notify_hide_job = self.root.after(
                timeout_ms + 2000, self._hide_notify_icon)
        except Exception:
            logging.exception("notification failed")

    def _hide_notify_icon(self) -> None:
        self._notify_hide_job = None
        if self._notifier:
            try:
                self._notifier.hide()
            except Exception:
                logging.exception("hide notification icon failed")

    # ---------- parse ----------

    def _parse(self) -> None:
        if self._busy or self._downloading:
            return
        raw = self.url_var.get().strip()
        if not raw:
            messagebox.showinfo("PanshFS", "请输入分享链接", parent=self.root)
            return
        try:
            parsed = pl.parse_link(raw)
        except pl.LinkError as exc:
            messagebox.showerror("PanshFS", str(exc), parent=self.root)
            return
        if parsed.kind == "realname":
            messagebox.showinfo("PanshFS",
                                "实名分享链接需要登录态，当前版本暂不支持匿名解析。\n"
                                "请让对方改为“共享给任意用户”的匿名链接。", parent=self.root)
            return
        password = self.password_var.get().strip()
        crypto_pw = self.crypto_var.get().strip()
        self._parse_gen += 1
        gen = self._parse_gen
        self._close_session()
        self._items = []
        self._selected.clear()
        self._clear_tree()
        self._info = None
        self._encrypted_kind = ""
        self._share_pw = ""
        self._manifest = None
        self._manifest_entries = {}
        self._cipher_by_rel = {}
        self._single_share = None
        self.info_var.set("")
        self._set_busy(True)
        self.status_var.set("正在解析分享链接…")

        def work() -> None:
            try:
                info = pl.get_link_info(parsed.link_id)
                self._put("info", (gen, info))
                if info.password_required and not password:
                    self._put("parse_error", (gen, "该分享链接需要访问密码，请填写后再次点击“解析”", True, False))
                    return
                self._put("status", "正在获取访问令牌…")
                session = pl.obtain_token(parsed.link_id, password or None)
                self._put("status", "正在读取分享内容…")
                roots = pl.list_root(session)
                if not roots:
                    raise pl.LinkError("分享中没有可下载的文件")

                encrypted_kind = ""
                manifest = None
                entry_map: dict[str, dict] = {}
                cipher_map: dict[str, pl.LinkItem] = {}
                single_info = None
                items: list[pl.LinkItem] = []

                root = roots[0]
                if len(roots) == 1 and not root.is_dir:
                    header = psc.fetch_item_header(session, root)
                    if pc.is_ciphertext(header, root.size):
                        encrypted_kind = "file"
                        if not crypto_pw:
                            self._put("parse_error", (gen, "这是加密分享，请输入加密分享密码后再次点击“解析”", False, True))
                            return
                        try:
                            single_info, share_name = psc.shared_file_header(header, crypto_pw)
                        except pc.WrongPassword:
                            self._put("parse_error", (gen, "加密分享密码不正确", False, True))
                            return
                        plain_name = share_name or root.display_name
                        disp = pl.LinkItem(
                            docid=root.docid, name=plain_name, is_dir=False,
                            size=single_info.plaintext_size, rev=root.rev,
                            modified=root.modified, rel_path=plain_name,
                        )
                        items = [disp]
                        cipher_map[plain_name] = root
                    else:
                        items = pl.list_tree(session, roots,
                                             on_progress=lambda p: self._put("status", f"正在读取目录：{p}"))
                else:
                    manifest_items = []
                    if root.is_dir:
                        try:
                            children = pl.list_dir(session, root.docid)
                        except Exception:
                            children = []
                        manifest_items = [item for item in children if not item.is_dir and is_manifest(item.display_name)]
                    if manifest_items:
                        encrypted_kind = "folder"
                        if not crypto_pw:
                            self._put("parse_error", (gen, "这是加密分享，请输入加密分享密码后再次点击“解析”", False, True))
                            return
                        with tempfile.TemporaryDirectory() as td:
                            for manifest_item in manifest_items:
                                mp = pl.download_file(session, manifest_item, Path(td) / manifest_item.display_name)
                                try:
                                    manifest = pc.decrypt_manifest(mp.read_bytes(), crypto_pw)
                                except pc.WrongPassword:
                                    continue
                                break
                        if manifest is None:
                            self._put("parse_error", (gen, "加密分享密码不正确", False, True))
                            return
                        raw_items = pl.list_tree(session, roots,
                                                 on_progress=lambda p: self._put("status", f"正在读取目录：{p}"))
                        root_prefix = root.display_name
                        for it in raw_items:
                            if is_manifest(it.display_name):
                                continue
                            rel = it.rel_path
                            if rel.startswith(root_prefix + "/"):
                                cipher_rel = rel[len(root_prefix) + 1:]
                            else:
                                cipher_rel = rel
                            entry = psc.find_entry(manifest, cipher_rel)
                            if entry is None:
                                if not it.is_dir:
                                    items.append(it)
                                    cipher_map[it.rel_path] = it
                                continue
                            plain_rel = (manifest.get("root_name") or root_prefix) + "/" + entry["path"]
                            disp = pl.LinkItem(
                                docid=it.docid, name=entry["path"].rsplit("/", 1)[-1],
                                is_dir=False, size=int(entry["size"]), rev=it.rev,
                                modified=it.modified, rel_path=plain_rel,
                            )
                            items.append(disp)
                            entry_map[plain_rel] = entry
                            cipher_map[plain_rel] = it
                    else:
                        items = pl.list_tree(session, roots,
                                             on_progress=lambda p: self._put("status", f"正在读取目录：{p}"))

                if not items:
                    raise pl.LinkError("分享中没有可下载的文件")
                for it in items:
                    if not pl.check_download(session, it.docid):
                        raise pl.LinkError(f"该分享不允许下载：{it.rel_path or it.name}")
                self._put("parsed", (gen, session, info, items, encrypted_kind, manifest,
                                      entry_map, cipher_map, single_info, crypto_pw))
            except pl.LinkPasswordRequired as exc:
                self._put("parse_error", (gen, str(exc), True, False))
            except pl.LinkPasswordWrong as exc:
                self._put("parse_error", (gen, str(exc), True, False))
            except Exception as exc:  # noqa: BLE001
                logging.exception("link parse failed")
                self._put("parse_error", (gen, str(exc), False, False))

        self._submit(work)

    def _on_info(self, payload) -> None:
        gen, info = payload
        if gen != self._parse_gen:
            return
        self._info = info
        expiry = info.expires_at.replace("T", " ")[:19] if info.expires_at else "未知"
        kind = "文件夹" if info.item_type in ("folder", "dir") else "文件"
        self.info_var.set(f"标题：{info.title or '（无）'}    有效期：{expiry}    类型：{kind}")
        if info.password_required:
            self.password_label.grid()
            self.password_entry.grid()

    def _on_parsed(self, gen, session, info, items, encrypted_kind="", manifest=None,
                   entry_map=None, cipher_map=None, single_info=None, crypto_pw="") -> None:
        if gen != self._parse_gen:
            try:
                session.close()
            except Exception:
                pass
            return
        self._session = session
        self._info = info
        self._items = items
        self._selected = set(range(len(items)))
        self._encrypted_kind = encrypted_kind
        self._manifest = manifest
        self._manifest_entries = entry_map or {}
        self._cipher_by_rel = cipher_map or {}
        self._single_share = single_info
        self._share_pw = crypto_pw
        if encrypted_kind:
            self.crypto_label.grid()
            self.crypto_entry.grid()
        self._fill_tree()
        total = sum(max(0, it.size) for it in items)
        extra = "（加密分享，下载后自动解密）" if encrypted_kind else ""
        self.info_var.set(
            f"标题：{info.title or '（无）'}    共 {len(items)} 个文件，{pl.format_size(total)} {extra}"
        )
        self.status_var.set("解析完成，选择保存位置后点击“开始下载”")
        self._set_busy(False)
        self._update_start_state()

    def _on_parse_error(self, payload) -> None:
        if len(payload) == 4:
            gen, message, show_password, show_crypto = payload
        else:
            gen, message, show_password = payload
            show_crypto = False
        if gen != self._parse_gen:
            return
        self._set_busy(False)
        self.status_var.set(message)
        if show_password:
            self.password_label.grid()
            self.password_entry.grid()
        if show_crypto:
            self.crypto_label.grid()
            self.crypto_entry.grid()
        if show_password or show_crypto:
            try:
                (self.password_entry if show_password else self.crypto_entry).focus_set()
            except Exception:
                pass
        else:
            messagebox.showerror("PanshFS", message, parent=self.root)

    # ---------- tree ----------

    def _clear_tree(self) -> None:
        for iid in self.tree.get_children():
            self.tree.delete(iid)

    def _fill_tree(self) -> None:
        self._clear_tree()
        for idx, item in enumerate(self._items):
            self.tree.insert("", "end", iid=str(idx),
                             values=(item.rel_path or item.name,
                                     pl.format_size(item.size),
                                     CHECKED if idx in self._selected else UNCHECKED))

    def _refresh_marks(self) -> None:
        for idx in range(len(self._items)):
            iid = str(idx)
            if self.tree.exists(iid):
                vals = list(self.tree.item(iid, "values"))
                vals[2] = CHECKED if idx in self._selected else UNCHECKED
                self.tree.item(iid, values=vals)

    def _set_all(self, on: bool) -> None:
        if not self._items:
            return
        self._selected = set(range(len(self._items))) if on else set()
        self._refresh_marks()
        self._update_start_state()

    def _update_start_state(self) -> None:
        ok = bool(self._session and self._selected and not self._busy and not self._downloading)
        self.start_btn.configure(state="normal" if ok else "disabled")

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self.parse_btn.configure(state=state)
        self.paste_btn.configure(state=state)
        self.url_entry.configure(state=state)
        self.password_entry.configure(state=state)
        self.crypto_entry.configure(state=state)
        if busy:
            self.start_btn.configure(state="disabled")
        else:
            self._update_start_state()

    # ---------- destination ----------

    def _browse(self) -> None:
        path = filedialog.askdirectory(parent=self.root, initialdir=self.dest_var.get() or str(Path.home()))
        if path:
            self.dest_var.set(path)

    def _open_folder(self) -> None:
        path = self._saved_dir or self.dest_var.get()
        if path and os.path.isdir(path):
            try:
                os.startfile(path)
            except Exception:
                logging.exception("open folder failed")

    # ---------- download ----------

    def _start(self) -> None:
        if self._downloading or not self._session or not self._selected:
            return
        items = [self._items[i] for i in sorted(self._selected) if 0 <= i < len(self._items)]
        if not items:
            return
        dest = Path(self.dest_var.get().strip() or str(pansh_paths.DOWNLOAD_DIR))
        try:
            dest.mkdir(parents=True, exist_ok=True)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("PanshFS", f"无法创建保存目录：{exc}", parent=self.root)
            return
        self._last_dir = str(dest)
        _save_last_dir(str(dest))
        self._saved_dir = str(dest)
        _save_last_dir(str(dest))

        conflict = {"自动改名": "rename", "覆盖": "overwrite", "跳过": "skip"}.get(
            self.conflict_var.get(), "rename")
        self._downloading = True
        self._cancel = threading.Event()
        self._speed_t0 = time.monotonic()
        self._speed_b0 = 0
        self.progress_var.set(0)
        self.progress["maximum"] = 1000
        self._set_busy(True)
        self.cancel_btn.configure(state="normal")
        self.open_btn.configure(state="disabled")
        self.status_var.set("开始下载…")
        self._dl_started = time.monotonic()
        total_bytes = sum(max(0, it.size) for it in items)
        try:
            minimized = self.root.state() == "iconic"
        except Exception:
            minimized = False
        if total_bytes >= 20 * 1024 * 1024 or minimized:
            self._notify("PanshFS 下载",
                         f"开始下载 {len(items)} 个文件（{pl.format_size(total_bytes)}）")

        session = self._session
        cancel = self._cancel

        def work() -> None:
            try:
                def cb(name: str, done: int, total: int, overall: int, overall_total: int) -> None:
                    self._put("progress", (name, done, total, overall, overall_total))

                if self._encrypted_kind:
                    saved, errors = self._download_encrypted(session, items, dest, conflict, cb, cancel)
                else:
                    saved, errors = pl.download_items(
                        session, items, dest, conflict=conflict, progress=cb, cancel=cancel
                    )
                self._put("finished", (saved, errors, str(dest)))
            except pl.LinkCancelled:
                self._put("finished", ([], [], str(dest)))
            except Exception as exc:  # noqa: BLE001
                logging.exception("link download failed")
                self._put("failed", str(exc))

        self._submit(work)

    def _download_encrypted(self, session, items, dest, conflict, cb, cancel):
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        total_bytes = sum(max(0, it.size) for it in items)
        done_before = 0
        saved: list[Path] = []
        errors: list[str] = []
        for it in items:
            if cancel and cancel.is_set():
                break
            rel = it.rel_path or it.name
            parts = [pl._sanitize_component(p) for p in rel.replace("\\", "/").split("/") if p]
            target = dest / Path(*parts)
            final = pl.resolve_conflict(target, conflict)
            if final is None:
                done_before += max(0, it.size)
                continue
            cipher_item = self._cipher_by_rel.get(rel)
            if cipher_item is None:
                errors.append(f"{rel}: 缺少密文映射")
                done_before += max(0, it.size)
                continue
            final.parent.mkdir(parents=True, exist_ok=True)
            temp_cipher = dest / (".panshfs_" + uuid.uuid4().hex + ".part")

            def on_prog(done: int, total: int, _it=it, _base=done_before) -> None:
                frac = (done / total) if total else 1.0
                overall = _base + int(max(0, _it.size) * frac)
                cb(_it.rel_path or _it.name, done, total, overall, total_bytes)

            try:
                pl.download_file(session, cipher_item, temp_cipher, progress=on_prog, cancel=cancel)
                if self._encrypted_kind == "file":
                    psc.decrypt_single_file(temp_cipher, final, self._share_pw)
                else:
                    entry = self._manifest_entries.get(rel)
                    if entry is None:
                        temp_cipher.replace(final)
                    else:
                        pc.decrypt_file_with_params(temp_cipher, final, **psc.entry_params(entry))
                saved.append(final)
            except pl.LinkCancelled:
                break
            except Exception as exc:  # noqa: BLE001
                logging.exception("decrypt download failed: %s", rel)
                errors.append(f"{rel}: {exc}")
            finally:
                for leftover in (temp_cipher, temp_cipher.with_name(temp_cipher.name + ".part")):
                    try:
                        leftover.unlink()
                    except OSError:
                        pass
            done_before += max(0, it.size)
        return saved, errors

    def _on_progress(self, name: str, done: int, total: int, overall: int, overall_total: int) -> None:
        pct = (overall / overall_total * 1000) if overall_total else 0
        self.progress_var.set(min(1000, pct))
        now = time.monotonic()
        dt = now - self._speed_t0
        if dt >= 0.5:
            speed = (overall - self._speed_b0) / dt
            self._speed_text = f"{pl.format_size(int(speed))}/s"
            self._speed_t0 = now
            self._speed_b0 = overall
        file_pct = (done / total * 100) if total else 0
        self.status_var.set(
            f"正在下载：{name}  {file_pct:.0f}%  "
            f"（{pl.format_size(overall)} / {pl.format_size(overall_total)}，{self._speed_text}）"
        )

    def _on_finished(self, saved, errors, dest) -> None:
        self._downloading = False
        self.cancel_btn.configure(state="disabled")
        self._set_busy(False)
        self._update_start_state()
        if self._cancel and self._cancel.is_set():
            self.status_var.set("已取消；已下载的部分保留为 .part，可再次解析同一链接继续")
        elif errors:
            self.status_var.set(f"完成，但有 {len(errors)} 个文件失败")
            self._notify("PanshFS 下载",
                         f"完成，但 {len(errors)} 个文件失败：{errors[0]}",
                         level="warning")
            messagebox.showwarning(
                "PanshFS",
                "部分文件下载失败：\n" + "\n".join(errors[:10]),
                parent=self.root,
            )
        else:
            self.progress_var.set(1000)
            self.status_var.set(f"下载完成，共 {len(saved)} 个文件")
            self.open_btn.configure(state="normal")
            total = sum(Path(p).stat().st_size for p in saved if Path(p).exists())
            elapsed = (time.monotonic() - self._dl_started) if self._dl_started else 0.0
            self._notify("PanshFS 下载完成",
                         f"{len(saved)} 个文件，{pl.format_size(total)}，用时 {elapsed:.1f}s，"
                         f"已保存到 {dest}")
        if saved:
            self.open_btn.configure(state="normal")
        self._saved_dir = dest or self._saved_dir

    def _on_failed(self, message: str) -> None:
        self._downloading = False
        self.cancel_btn.configure(state="disabled")
        self._set_busy(False)
        self._update_start_state()
        self.status_var.set(f"下载失败：{message}")
        self._notify("PanshFS 下载失败", str(message)[:200], level="error")
        messagebox.showerror("PanshFS", f"下载失败：{message}", parent=self.root)

    def _cancel_download(self) -> None:
        if self._cancel:
            self._cancel.set()
            self.status_var.set("正在取消…")

    # ---------- lifecycle ----------

    def _close_session(self) -> None:
        if self._session:
            try:
                self._session.close()
            except Exception:
                pass
            self._session = None

    def _close(self) -> None:
        if self._downloading and self._cancel and not messagebox.askyesno(
                "PanshFS", "正在下载，确定要取消并退出吗？", parent=self.root):
            return
        if self._cancel:
            self._cancel.set()
        self._closed = True
        if self._notify_hide_job:
            try:
                self.root.after_cancel(self._notify_hide_job)
            except Exception:
                pass
            self._notify_hide_job = None
        if self._notifier:
            try:
                self._notifier.close()
            except Exception:
                logging.exception("notifier close failed")
        self._close_session()
        try:
            self.root.destroy()
        except Exception:
            pass


def main(argv=None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("url", nargs="?", default="")
    args = parser.parse_args(argv)


    pansh_paths.ensure_dirs()
    pansh_paths.configure_logging("link_dl")

    root = create_root()

    def report_callback_exception(exc, value, tb):
        logging.error("Tk callback error", exc_info=(exc, value, tb))
        try:
            messagebox.showerror("PanshFS", f"界面错误：{value}")
        except Exception:
            pass

    root.report_callback_exception = report_callback_exception
    LinkDownloadDialog(root, initial_url=args.url)
    root.mainloop()


if __name__ == "__main__":
    main()
