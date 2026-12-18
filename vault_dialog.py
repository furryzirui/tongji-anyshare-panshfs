"""Tk dialog for PanshFS vault management: init / unlock / lock / change password."""
from __future__ import annotations

import argparse
import ctypes
import logging
import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk

import pansh_crypt as pc
import pansh_paths
import pansh_vault as pv
from pansh_api import PanshAPI


class VaultDialog:
    def __init__(self, root: tk.Tk):
        self.root = root
        self._q: queue.Queue = queue.Queue()
        self._closed = False
        self._busy = False
        self._config: pc.VaultConfig | None = None
        self._state = "loading"

        self.status_var = tk.StringVar(value="正在检查保险库状态…")
        self.pw_var = tk.StringVar()
        self.pw2_var = tk.StringVar()
        self.old_var = tk.StringVar()
        self.new_var = tk.StringVar()
        self.new2_var = tk.StringVar()
        self.rec_var = tk.StringVar()
        self.rec_new_var = tk.StringVar()
        self.rec_new2_var = tk.StringVar()

        self._build()
        self.root.protocol("WM_DELETE_WINDOW", self._close)
        self.root.after(100, self._poll)
        self._refresh()

    def _build(self) -> None:
        root = self.root
        root.title("PanshFS 保险库")
        root.geometry("520x560")
        root.minsize(500, 520)
        try:
            root.iconbitmap(str(pansh_paths.resource_path("panshfs.ico")))
        except Exception:
            pass

        main = ttk.Frame(root, padding=12)
        main.pack(fill="both", expand=True)

        ttk.Label(main, textvariable=self.status_var, wraplength=480).pack(fill="x", pady=(0, 8))
        ttk.Button(main, text="刷新状态", command=self._refresh).pack(anchor="w", pady=(0, 8))

        # init frame
        self.init_frame = ttk.LabelFrame(main, text="初始化保险库", padding=8)
        ttk.Label(self.init_frame, text="保险库（P:\\Vault）尚未初始化。\n"
                  "初始化后，放进该目录的文件会在本机加密后再上传，服务端只存密文。").pack(anchor="w")
        ttk.Label(self.init_frame, text="设置保险库口令（至少 4 个字符）").pack(anchor="w", pady=(8, 0))
        ttk.Entry(self.init_frame, textvariable=self.pw_var, show="*").pack(fill="x", pady=2)
        ttk.Label(self.init_frame, text="确认口令").pack(anchor="w", pady=(4, 0))
        ttk.Entry(self.init_frame, textvariable=self.pw2_var, show="*").pack(fill="x", pady=2)
        ttk.Button(self.init_frame, text="初始化", command=self._do_init).pack(anchor="w", pady=(8, 0))

        # locked frame
        self.locked_frame = ttk.LabelFrame(main, text="解锁保险库", padding=8)
        ttk.Label(self.locked_frame, text="口令").pack(anchor="w")
        ttk.Entry(self.locked_frame, textvariable=self.pw_var, show="*").pack(fill="x", pady=2)
        ttk.Button(self.locked_frame, text="解锁", command=self._do_unlock).pack(anchor="w", pady=(6, 0))
        ttk.Separator(self.locked_frame).pack(fill="x", pady=10)
        ttk.Label(self.locked_frame, text="忘记口令？用恢复密钥重置口令").pack(anchor="w")
        ttk.Label(self.locked_frame, text="恢复密钥").pack(anchor="w", pady=(6, 0))
        ttk.Entry(self.locked_frame, textvariable=self.rec_var).pack(fill="x", pady=2)
        ttk.Label(self.locked_frame, text="新口令").pack(anchor="w", pady=(4, 0))
        ttk.Entry(self.locked_frame, textvariable=self.rec_new_var, show="*").pack(fill="x", pady=2)
        ttk.Label(self.locked_frame, text="确认新口令").pack(anchor="w", pady=(4, 0))
        ttk.Entry(self.locked_frame, textvariable=self.rec_new2_var, show="*").pack(fill="x", pady=2)
        ttk.Button(self.locked_frame, text="用恢复密钥重置", command=self._do_recovery).pack(anchor="w", pady=(6, 0))

        # unlocked frame
        self.unlocked_frame = ttk.LabelFrame(main, text="保险库已解锁", padding=8)
        ttk.Label(self.unlocked_frame, text="当前设备会自动解锁（DPAPI 缓存）。").pack(anchor="w")
        ttk.Button(self.unlocked_frame, text="锁定", command=self._do_lock).pack(anchor="w", pady=(6, 0))
        ttk.Separator(self.unlocked_frame).pack(fill="x", pady=10)
        ttk.Label(self.unlocked_frame, text="修改口令").pack(anchor="w")
        ttk.Label(self.unlocked_frame, text="当前口令").pack(anchor="w", pady=(6, 0))
        ttk.Entry(self.unlocked_frame, textvariable=self.old_var, show="*").pack(fill="x", pady=2)
        ttk.Label(self.unlocked_frame, text="新口令").pack(anchor="w", pady=(4, 0))
        ttk.Entry(self.unlocked_frame, textvariable=self.new_var, show="*").pack(fill="x", pady=2)
        ttk.Label(self.unlocked_frame, text="确认新口令").pack(anchor="w", pady=(4, 0))
        ttk.Entry(self.unlocked_frame, textvariable=self.new2_var, show="*").pack(fill="x", pady=2)
        ttk.Button(self.unlocked_frame, text="修改口令", command=self._do_change).pack(anchor="w", pady=(6, 0))

        self.frames = {
            "uninit": self.init_frame,
            "locked": self.locked_frame,
            "unlocked": self.unlocked_frame,
        }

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
                    if kind == "status":
                        self.status_var.set(str(payload))
                    elif kind == "state":
                        self._on_state(*payload)
                    elif kind == "error":
                        self._on_error(payload)
                    elif kind == "recovery":
                        self._on_recovery(payload)
                    elif kind == "done":
                        self._busy = False
                        for var in (self.pw_var, self.pw2_var, self.old_var, self.new_var,
                                    self.new2_var, self.rec_var, self.rec_new_var,
                                    self.rec_new2_var):
                            var.set("")
                        self._refresh()
                except Exception:
                    logging.exception("vault dialog dispatch failed")
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _submit(self, work) -> None:
        if self._busy:
            return
        self._busy = True
        self.status_var.set("处理中…")

        def run() -> None:
            try:
                work()
            except Exception as exc:  # noqa: BLE001
                logging.exception("vault worker failed")
                self._put("error", str(exc))
        threading.Thread(target=run, daemon=True).start()

    def _on_state(self, state: str, detail: str) -> None:
        self._busy = False
        self._state = state
        for key, frame in self.frames.items():
            if key == state:
                frame.pack(fill="both", expand=True, pady=(4, 0))
            else:
                frame.pack_forget()
        self.status_var.set(detail)

    def _on_error(self, message: str) -> None:
        self._busy = False
        self.status_var.set(f"失败：{message}")
        messagebox.showerror("PanshFS 保险库", message, parent=self.root)

    def _on_recovery(self, recovery: str) -> None:
        self._busy = False
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(recovery)
        except Exception:
            pass
        messagebox.showinfo(
            "PanshFS 保险库",
            "保险库已初始化。\n\n恢复密钥（只显示这一次，已复制到剪贴板）：\n\n"
            f"{recovery}\n\n请抄写到离线安全的地方。忘记口令且丢失恢复密钥将无法恢复数据。",
            parent=self.root,
        )
        self._refresh()

    # ---------- actions ----------

    def _refresh(self) -> None:
        self.status_var.set("正在检查保险库状态…")

        def work() -> None:
            try:
                api = PanshAPI()
                config = pv.load_config(api)
                if config is None:
                    self._put("state", ("uninit", "保险库尚未初始化（P:\\Vault）"))
                    return
                self._config = config
                cached = pc.load_dpapi_cache(config, pansh_paths.DATA_DIR)
                if cached is not None:
                    self._put("state", ("unlocked", "保险库已解锁（本机自动解锁已启用）"))
                else:
                    self._put("state", ("locked", "保险库已锁定，请输入口令解锁"))
            except Exception as exc:  # noqa: BLE001
                logging.exception("vault refresh failed")
                self._put("error", str(exc))

        self._submit(work)

    def _do_init(self) -> None:
        pw = self.pw_var.get()
        if len(pw) < 4:
            messagebox.showinfo("PanshFS 保险库", "口令至少 4 个字符", parent=self.root)
            return
        if pw != self.pw2_var.get():
            messagebox.showinfo("PanshFS 保险库", "两次输入的口令不一致", parent=self.root)
            return
        self._submit(lambda: self._init_work(pw))

    def _init_work(self, pw: str) -> None:
        try:
            api = PanshAPI()
            vault, recovery = pv.init_vault(api, pw, data_dir=pansh_paths.DATA_DIR)
            self._put("recovery", recovery)
        except Exception as exc:  # noqa: BLE001
            self._put("error", str(exc))

    def _do_unlock(self) -> None:
        pw = self.pw_var.get()
        if not pw:
            messagebox.showinfo("PanshFS 保险库", "请输入口令", parent=self.root)
            return

        def work() -> None:
            try:
                api = PanshAPI()
                pv.unlock_vault(api, pw, data_dir=pansh_paths.DATA_DIR)
                self._put("done", None)
            except Exception as exc:  # noqa: BLE001
                self._put("error", str(exc))

        self._submit(work)

    def _do_lock(self) -> None:
        pv.lock_vault(pansh_paths.DATA_DIR)
        self._refresh()

    def _do_change(self) -> None:
        old, new, new2 = self.old_var.get(), self.new_var.get(), self.new2_var.get()
        if len(new) < 4:
            messagebox.showinfo("PanshFS 保险库", "新口令至少 4 个字符", parent=self.root)
            return
        if new != new2:
            messagebox.showinfo("PanshFS 保险库", "两次输入的新口令不一致", parent=self.root)
            return

        def work() -> None:
            try:
                api = PanshAPI()
                pv.change_password(api, old, new, data_dir=pansh_paths.DATA_DIR)
                self._put("done", None)
            except Exception as exc:  # noqa: BLE001
                self._put("error", str(exc))

        self._submit(work)

    def _do_recovery(self) -> None:
        recovery, new, new2 = self.rec_var.get().strip(), self.rec_new_var.get(), self.rec_new2_var.get()
        if not recovery:
            messagebox.showinfo("PanshFS 保险库", "请输入恢复密钥", parent=self.root)
            return
        if len(new) < 4:
            messagebox.showinfo("PanshFS 保险库", "新口令至少 4 个字符", parent=self.root)
            return
        if new != new2:
            messagebox.showinfo("PanshFS 保险库", "两次输入的新口令不一致", parent=self.root)
            return

        def work() -> None:
            try:
                api = PanshAPI()
                pv.unlock_vault_with_recovery(api, recovery, new, data_dir=pansh_paths.DATA_DIR)
                self._put("done", None)
            except Exception as exc:  # noqa: BLE001
                self._put("error", str(exc))

        self._submit(work)

    def _close(self) -> None:
        self._closed = True
        try:
            self.root.destroy()
        except Exception:
            pass


def main(argv=None) -> None:
    argparse.ArgumentParser().parse_args(argv or [])
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

    pansh_paths.ensure_dirs()
    pansh_paths.configure_logging("vault")
    root = tk.Tk()

    def report_callback_exception(exc, value, tb):
        logging.error("Tk callback error", exc_info=(exc, value, tb))
        try:
            messagebox.showerror("PanshFS 保险库", f"界面错误：{value}")
        except Exception:
            pass

    root.report_callback_exception = report_callback_exception
    VaultDialog(root)
    root.mainloop()


if __name__ == "__main__":
    main()
