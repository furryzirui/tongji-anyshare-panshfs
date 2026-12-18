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

## Local preview

- The tray shows the used and total personal AnyShare quota. Signing in mounts the drive and signing out unmounts it. **打开云盘** opens the drive.
- In **加密设置** (Encryption settings), use **添加密钥** (Add key) to paste a key or full share message or generate a key. The list shows masked previews. Select an upload key and enable **新增文件自动加密** to encrypt new and copied files before upload. Existing PanshFS ciphertext is uploaded byte for byte.
- Encrypted files use `.psfenc`. When a key matches, the mounted drive hides that suffix in the display name and serves the decrypted view without modifying the cloud object. Colliding display names use short numbers such as `Report (1).docx`.
- Double-click `.psfenc` to open **File Encryption**. The dialog updates local and cloud files in place. Choose a key to encrypt or change keys, or choose **No Encryption** to replace the encrypted file with plaintext. If the output name is occupied, PanshFS adds a short number and keeps the other file.
- In the modern Windows 11 context menu, open **PanshFS → 文件加解密** (File encryption). Select a key to encrypt or change keys, or select **不加密** and confirm to replace the cloud version with plaintext.
- The Windows user profile protects the local key store with DPAPI. To regain access after deleting a key, import a saved copy of that key. The previous Vault folder appears as an ordinary folder. The Vault manager and recovery-key workflow have been removed.

## Sharing and transfers

1. Choose **PanshFS → 分享** in Explorer. Plaintext and unlocked items support external and named-recipient sharing. The address book is saved per account, and each recipient has their own access level for the current share.
2. External links take an optional numerical extraction code of at least four digits. Folder links can allow uploads. The app copies the link, optional extraction code, and the existing matching encryption keys. Those keys also unlock other files protected by them.
3. After transferring through AnyShare, paste the share message into **加密设置 → 添加密钥** to import all matching keys. A file that relies on a legacy encrypted manifest still needs that manifest with its folder.

AnyShare can see names, sizes, directory structure, and timestamps. Local caches and temporary files may contain decrypted content.

## Build and deploy

The offline preview installer targets Windows 11 x64 and includes WinFsp 2.2. Setup groups the driver check and Explorer extension registration in one administrator prompt.

Building requires Python 3.11, the Visual Studio C++ x64 build tools, the Windows SDK, and Inno Setup 6.5.

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt 'pyinstaller>=6.3,<7'
.venv\Scripts\python.exe -m unittest discover -s tests -p 'test*.py' -v
.\build.ps1
```

The build produces `dist\PanshFS-Setup-0.3.7-Preview-x64.exe`. Setup installs to `%LOCALAPPDATA%\Programs\PanshFS Test` and retains the existing login and key store. Start the app from the installer or the **PanshFS 测试版** Start shortcut. Restart Windows Explorer if it still displays the previous unlock badge.

To run directly from source, use `.venv\Scripts\python.exe panshfs_main.py --tray`. The Windows 11 menu uses the deployed app and shell extension. Use `.\packaging\install-explorer.ps1 -Uninstall` to unregister that extension.

## Development

| File | Role |
| --- | --- |
| `panshfs.py` | WinFsp drive and upload policy |
| `pansh_keys.py` | Local key store |
| `pansh_crypt.py`, `pansh_content.py` | Chunked encryption, ciphertext recognition, and key matching |
| `pansh_share_crypt.py`, `pansh_manifests.py` | Encrypted sharing and reads after transfer |
| `pansh_file_operations.py` | Explicit encryption, key changes, and decryption |
| `pansh_ui/` | Desktop dialogs, DPI-aware layout, and clipboard utilities |
| `panshfs_tray.py`, `shell/` | Tray, Windows 11 context menu, and file property page |
| `packaging/` | Build configuration, deployment scripts, and legacy tools |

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
