"""Standalone GUI login for PanshFS.

Runs the Tongji OAuth flow in-process via pansh_auth; no Pansh CLI or console
prompt is involved. On success the credential file is written and the caller
can retry the mount/share operation.
"""
import argparse
import ctypes
import queue
import threading
import tkinter as tk
from tkinter import ttk

import pansh_auth
from pansh_paths import configure_logging, resource_path

LOG = configure_logging("login")


class LoginDialog:
    def __init__(self, root: tk.Tk):
        self.root = root
        self._q: queue.Queue = queue.Queue()
        self._busy = False

        root.title("PanshFS 登录")
        root.geometry("460x300")
        root.minsize(420, 280)
        try:
            root.iconbitmap(str(resource_path("panshfs.ico")))
        except Exception:
            pass

        frame = ttk.Frame(root, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="同济 AnyShare 账号", font=("", 12, "bold")).pack(anchor="w")
        ttk.Label(
            frame,
            text="PanshFS 直接用你的账号登录；密码只用 RSA 加密后发送，不会明文保存。",
            foreground="#555",
            wraplength=410,
        ).pack(anchor="w", pady=(4, 12))

        form = ttk.Frame(frame)
        form.pack(fill="x")
        ttk.Label(form, text="账号").grid(row=0, column=0, sticky="w", pady=4)
        self.user_var = tk.StringVar(value=pansh_auth.username() or "")
        self.user_entry = ttk.Entry(form, textvariable=self.user_var)
        self.user_entry.grid(row=0, column=1, sticky="ew", padx=8, pady=4)
        ttk.Label(form, text="密码").grid(row=1, column=0, sticky="w", pady=4)
        self.pass_var = tk.StringVar()
        self.pass_entry = ttk.Entry(form, textvariable=self.pass_var, show="*")
        self.pass_entry.grid(row=1, column=1, sticky="ew", padx=8, pady=4)
        form.columnconfigure(1, weight=1)

        self.remember = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            frame,
            text="记住密码（RSA 加密存储，用于自动续期）",
            variable=self.remember,
        ).pack(anchor="w", pady=(8, 0))

        self.status_var = tk.StringVar(value="")
        ttk.Label(
            frame, textvariable=self.status_var, foreground="#b00020", wraplength=410
        ).pack(anchor="w", pady=(8, 0))

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(12, 0))
        self.login_btn = ttk.Button(buttons, text="登录", command=self._login)
        self.login_btn.pack(side="left")
        ttk.Button(buttons, text="取消", command=self.root.destroy).pack(side="right")

        root.bind("<Return>", lambda _event: self._login())
        root.after(100, self._poll)
        root.after(200, self._focus)

    def _focus(self) -> None:
        try:
            self.root.lift()
            self.root.attributes("-topmost", True)
            self.root.after(300, lambda: self.root.attributes("-topmost", False))
            self.root.focus_force()
            if self.user_var.get().strip():
                self.pass_entry.focus_set()
            else:
                self.user_entry.focus_set()
        except Exception:
            pass

    def _login(self) -> None:
        if self._busy:
            return
        username = self.user_var.get().strip()
        password = self.pass_var.get()
        remember = self.remember.get()
        if not username or not password:
            self.status_var.set("请输入账号和密码")
            return
        self._busy = True
        self.login_btn.configure(state="disabled")
        self.status_var.set("正在登录…")

        def work() -> None:
            try:
                record = pansh_auth.login(username, password, remember=remember)
            except BaseException as exc:  # noqa: BLE001
                self._q.put(("err", exc))
            else:
                self._q.put(("ok", record))

        threading.Thread(target=work, daemon=True).start()

    def _poll(self) -> None:
        try:
            while True:
                kind, payload = self._q.get_nowait()
                if kind == "ok":
                    self.status_var.set("登录成功")
                    LOG.info("login ok user=%s", self.user_var.get())
                    self.root.after(300, self.root.destroy)
                else:
                    self._busy = False
                    self.login_btn.configure(state="normal")
                    message = str(payload) or payload.__class__.__name__
                    lowered = message.lower()
                    if "vcode" in lowered or "dual" in lowered or "验证" in message:
                        message += "（该账号可能需要验证码/二次验证，请先用网页版登录或联系管理员）"
                    self.status_var.set(f"登录失败：{message}")
                    LOG.warning("login failed: %r", payload)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", default=pansh_auth.PROFILE)
    parser.parse_args([] if argv is None else argv)
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass
    root = tk.Tk()
    LoginDialog(root)
    root.mainloop()


if __name__ == "__main__":
    main()
