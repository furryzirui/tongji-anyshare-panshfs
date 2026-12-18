<p align="center">
  <img src="docs/banner.png" alt="PanshFS banner">
</p>

<h1 align="center">PanshFS</h1>

<p align="center">
  A lightweight, open-source Windows drive for <b>Tongji AnyShare</b>.<br>
  Native Explorer access, on-demand downloads, and a share dialog — without the
  official client or its DLP hook.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-2fa84f"></a>
  <img alt="Platform: Windows 10/11" src="https://img.shields.io/badge/platform-Windows%2010%2F11-0b3d91">
  <img alt="Python 3.11" src="https://img.shields.io/badge/python-3.11-0b3d91">
</p>

[English](README.md) | [简体中文](README.zh-CN.md)

## Why

The official AnyShare client mounts a drive but also installs a global DLP hook
that injects into every GUI process (and has crashed Windows Terminal on some
machines). PanshFS takes a different route:

- WinFsp user-mode filesystem → a real `P:` drive with native Explorer operations.
- Pansh handles login/API; PanshFS adds the drive, cache, uploads, and sharing.
- No global hooks, no extra kernel filter driver, no background agent beyond the tray.

## Screenshots

![P: in Explorer](docs/screenshots/explorer.png)

| Anonymous share | Realname share |
| --- | --- |
| ![Anonymous share](docs/screenshots/share-anonymous.png) | ![Realname share](docs/screenshots/share-realname.png) |

## How it works

```
Explorer / any Win32 app
        |  CreateFile / ReadFile / FindFirstFile ...
        v
WinFsp kernel driver  ->  PanshFS (Python, user mode)
        |                       |
        |                       +- metadata: /efast/v1 (getinfobypath, dir/list)
        |                       +- reads: pre-signed S3 URL, HTTP Range
        |                       +- writes: temp file -> single/multipart upload
        |                       +- shares: /shared-link/v1 + /eacp/v1
        v
Tongji AnyShare (yunpan.tongji.edu.cn)
```

## Features

- `P:` read/write drive; on-demand downloads; HTTP Range for large files.
- Single-request uploads under 5 GiB; 200 MiB multipart above.
- Tray: mount/unmount, open the drive/web UI, share, clear cache.
- Share dialog:
  - 共享给任意用户 (anonymous, external): password, preview/download/upload.
  - 共享给指定用户 (realname, org-internal): user search and department tree,
    uniform permission tier.
  - Expiry: 1 / 7 / 30 days, permanent, or a custom date.
- Explorer context menu on `P:\` files and folders (classic "Show more options").
- Links are verified before being returned; `202` approval is reported.
- Tray share-link downloader: paste an AnyShare link, list files/folders,
  resume with HTTP Range, handle password-protected links, and decrypt
  encrypted shares.
- Vault (`P:\Vault\`): transparent client-side encryption (AES-256-GCM chunks,
  AES-256-SIV file names, Argon2id, DPAPI auto-unlock); the server
  only stores ciphertext.
- Encrypted sharing: share vault items with an independent share password
  (separate from the AnyShare link password); recipients decrypt via the
  PanshFS link downloader.

## Download

Grab an installer from [Releases](https://github.com/fibriformSyrup/tongji-anyshare-panshfs/releases/latest):

- **`PanshFS-Setup-Online.exe`** — downloads WinFsp during setup.
- **`PanshFS-Setup-Offline.exe`** — includes WinFsp 2.2.26323 (no network needed).

If GitHub is unreachable (common on some campus networks), use the offline
installer; the online one fetches WinFsp from the WinFsp GitHub release.

Supported: **Windows 10 22H2+ / Windows 11, x64**. ARM64 and x86 are not
supported (winfspy has no ARM64 wheel). The installer installs per-user; only
WinFsp needs one UAC prompt. After install, sign in with your Tongji account and
`P:` appears; the tray and the Explorer menu are ready.

On Windows 11 the share verb lives under **Show more options**.

## From source (developers)

### Requirements

- Windows 10/11 x64
- [WinFsp](https://winfsp.dev/) 2.2+ (driver; GPLv3 with FLOSS exception)
- Python 3.11

### Install

```bash
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
```

Optional Explorer verb:

```powershell
powershell -ExecutionPolicy Bypass -File install-share-menu.ps1
```

Remove it with `uninstall-share-menu.ps1`.

### Run

```bash
.venv\Scripts\python panshfs_main.py --tray    # tray + auto-mount
.venv\Scripts\python panshfs_main.py --fs      # foreground filesystem
.venv\Scripts\python panshfs_main.py --share "P:\file.zip"
.venv\Scripts\python panshfs_main.py --login
```

The first run opens a GUI login for your Tongji account; no Pansh CLI login is
required. An existing Pansh profile is imported automatically.

## Share

- Right-click a file/folder on `P:` -> Show more options -> **PanshFS 分享…**
- Or tray -> **分享…**
- Or CLI:

```bash
python pansh_share.py "P:\file.zip" --days 7
python pansh_share.py "P:\file.zip" --permanent --password 1234
python pansh_share.py "P:\file.zip" --realname --to department:<id> --days 30
python pansh_share.py --delete <link_id>
```

## Link downloader

Tray -> **解析分享链接…** (or `PanshFS.exe --link-dl "<url>"`):

- Accepts `https://yunpan.tongji.edu.cn/link/<id>` links (file or folder).
- Password-protected links prompt for the AnyShare access password.
- Downloads stream to `.part` files and resume with HTTP Range; works for
  files larger than 5 GiB (the 5 GiB limit only applies to single-request
  uploads).
- Encrypted shares prompt for the separate **加密分享密码**.

## Encrypted vault

1. Tray -> **保险库…** -> initialize a password. The recovery key is shown
   once; store it offline.
2. Files and folders under `P:\Vault\` are encrypted on this machine before
   upload; the server sees ciphertext names (`*.pfs`) and ciphertext content.
3. Unlock is automatic on this device via Windows DPAPI; **锁定** removes the
   local DPAPI cache. Use the recovery key to reset a forgotten password.
4. Encrypted sharing: right-click an item inside `P:\Vault\` -> **PanshFS 分享…**
   -> set an independent **加密分享密码** (≥ 8 chars). The link title is generic
   (`加密分享`). The recipient opens the link with the PanshFS link downloader
   and enters the share password to decrypt.
   - Folder shares write an encrypted `.panshfs-share.json` manifest in the folder.
   - Single-file shares add a share slot to the file header and re-upload that
     file (the dialog warns about large files; prefer folder shares for them).

Security notes:

- The encryption share password must NOT be the AnyShare link access password:
  AnyShare knows the link password, which would let the server decrypt. The
  dialog keeps them as two separate fields.
- Metadata (ciphertext sizes, file count, timestamps, directory structure) is
  still visible to the server. Losing both the vault password and the recovery
  key makes the data unrecoverable. DPAPI protects against offline disk access
  or other Windows users, not against malware in the same user session.
- The local cache/temp directories (`%LOCALAPPDATA%\PanshFS\data`) still hold
  plaintext while files are open.

## Troubleshooting

- **WinFsp not found**: install WinFsp 2.2+ and reboot if needed.
- **401 / login errors**: tray -> **登录…**, or run `python panshfs_main.py --login`.
- **Context menu missing**: it lives under **Show more options** on Windows 11.
  Re-run the installer; the verb is HKCU and only applies to `P:`. The dialog
  still rejects non-`P:` paths.
- **Share returns "not active"**: campus throttling or approval; wait a minute or
  check the web UI. A `202` means approval was submitted.
- **Large file write is slow**: the upload API replaces the whole file; the first
  write-open downloads it.

## Development

```
pansh_paths.py      data/log paths, mount point, stop event
pansh_auth.py       in-process Tongji login/refresh (app-owned credentials)
pansh_api.py        Pansh API client + auth refresh
pansh_share.py      share-link API layer + CLI
pansh_link.py       share-link resolver + Range downloader
pansh_crypt.py      vault encryption format (AES-GCM/AES-SIV/Argon2id/DPAPI)
pansh_vault.py      vault lifecycle (init/unlock/change password)
pansh_share_crypt.py encrypted-share manifest + share slot helpers
panshfs.py          WinFsp filesystem (P:, vault path mapping)
panshfs_tray.py     system tray
login_dialog.py     first-run GUI login
share_dialog.py     standalone share dialog
link_download_dialog.py  share-link downloader dialog
vault_dialog.py     vault manager dialog
panshfs_main.py     single entrypoint (--fs/--tray/--share/--link-dl/--vault/--login/--stop)
PanshFS.spec        PyInstaller onedir spec
installer.iss       Inno Setup installer (online/offline)
build.ps1           build the frozen app and both installers
```

## Branding

Logo: [docs/logo.svg](docs/logo.svg) / [docs/logo.png](docs/logo.png).
Banner: [docs/banner.png](docs/banner.png). Prompts:
[docs/branding-prompts.md](docs/branding-prompts.md). The app icon
`panshfs.ico` is generated from the same mark.

## License

MIT — see [LICENSE](LICENSE). Third-party notices, including the WinFsp FLOSS
exception attribution and pystray LGPL compliance, are in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Dependencies: WinFsp (GPLv3 + FLOSS exception; installed by setup, bundled
unmodified in the offline package), winfspy (BSD), Pansh (MIT), pystray (LGPLv3),
httpx (BSD-3-Clause), Pillow (HPND).

## Disclaimer

Unofficial, not affiliated with or endorsed by Tongji University or AISHU. Use at
your own risk and comply with your organization's data-security policies; do not
use it to bypass DLP controls for protected documents.

## Credits

- [Pansh / PanCLI](https://github.com/Fucov/PanCLI) — AnyShare API and login.
- [WinFsp](https://github.com/winfsp/winfsp) — Windows filesystem framework.
