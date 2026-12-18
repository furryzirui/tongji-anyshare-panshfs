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

- The tray shows the used and total personal AnyShare quota. One item toggles mounting and another handles signing in or out.
- Open **加密设置** (Encryption settings) to add, import, or delete keys and choose the upload key. Turn on **加密上传** (Encrypt uploads) in the tray to encrypt new and copied files before upload. Existing PanshFS ciphertext is uploaded byte for byte.
- Cloud names and extensions remain unchanged. Explorer shows a lock badge on files stored as ciphertext. The drive opens a decrypted view when a saved key matches and serves the stored ciphertext when no key matches.
- The modern Windows 11 context menu has a **PanshFS** group with **加密 / 更换密钥** (Encrypt / Change key), **解密** (Decrypt), **加密设置** (Encryption settings), and **分享** (Share). Folder selections support sharing and settings. Confirming the Decrypt action replaces the current cloud version with plaintext.
- The Windows user profile protects the local key store with DPAPI. To regain access after deleting a key, import a saved copy of that key. The previous Vault folder appears as an ordinary folder. The Vault manager and recovery-key workflow have been removed.

## Sharing and transfers

1. Choose **PanshFS → 分享** in Explorer. Plaintext items support anonymous and named-recipient sharing. Encrypted items use an anonymous link and an independent encryption password.
2. When the link is active, PanshFS copies the link and any link-access and encryption passwords. Single-file shares generate an independent password. Folder shares include an encrypted manifest.
3. Recipients transfer the file or whole folder through the AnyShare website. In **加密设置 → 导入加密分享密码**, paste the encryption password or full share message. Open the transferred file from the PanshFS drive for transparent decryption. The cloud copy remains encrypted. A folder transfer should include its manifest.

AnyShare can see names, sizes, directory structure, and timestamps. Local caches and temporary files may contain decrypted content.

## Build and deploy

The preview targets Windows 11 x64. Install Python 3.11, WinFsp 2.2, the Visual Studio C++ x64 build tools, and the Windows SDK. The fork has no published Release.

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt 'pyinstaller>=6.3,<7'
.venv\Scripts\python.exe -m unittest discover -s tests -p 'test*.py' -v
.venv\Scripts\python.exe -m PyInstaller --noconfirm PanshFS.spec
.\build-explorer.ps1 -SignForLocalTesting
.\deploy-local.ps1
```

Deployment installs the preview into `%LOCALAPPDATA%\Programs\PanshFS Test`, adds **PanshFS 测试版** to Start, and launches the tray and `P:` drive. The first Explorer extension installation requires administrator approval for the local signing certificate and lock badge registration. Reopen Explorer windows that were open during setup if they have not refreshed.

To run directly from source, use `.venv\Scripts\python.exe panshfs_main.py --tray`. The Windows 11 menu uses the deployed app and shell extension. Use `.\install-explorer.ps1 -Uninstall` to unregister that extension.

## Development

| File | Role |
| --- | --- |
| `panshfs.py` | WinFsp drive and upload policy |
| `pansh_keys.py`, `keys_dialog.py` | Local key store and encryption settings |
| `pansh_crypt.py`, `pansh_content.py` | Chunked encryption, ciphertext recognition, and key matching |
| `pansh_share_crypt.py`, `pansh_manifests.py` | Encrypted sharing and reads after transfer |
| `pansh_file_operations.py`, `file_crypto_dialog.py` | Explicit encryption, key changes, and decryption |
| `panshfs_tray.py`, `shell/` | Tray, Windows 11 context menu, and lock badge |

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
