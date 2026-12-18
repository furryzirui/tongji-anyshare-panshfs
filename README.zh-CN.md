<p align="center">
  <img src="docs/banner.png" alt="PanshFS banner">
</p>

<h1 align="center">PanshFS</h1>

<p align="center">
  一个轻量、开源的 Windows 同济 AnyShare 网盘盘符。<br>
  原生资源管理器访问、按需下载、分享窗，不需要官方客户端，也没有它的全局 DLP Hook。
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-2fa84f"></a>
  <img alt="Platform: Windows 10/11" src="https://img.shields.io/badge/platform-Windows%2010%2F11-0b3d91">
  <img alt="Python 3.11" src="https://img.shields.io/badge/python-3.11-0b3d91">
</p>

[English](README.md) | 简体中文

## 为什么

官方 AnyShare 客户端会挂一个盘符，但同时安装全局 DLP Hook，注入每个 GUI 进程（在某些机器上还导致 Windows Terminal 崩溃）。PanshFS 换了一条路：

- WinFsp 用户态文件系统 → 一个真正的 `P:` 盘，资源管理器原生操作。
- Pansh 负责登录/API；PanshFS 增加盘符、缓存、上传和分享。
- 没有全局 Hook、没有额外的内核过滤驱动，除了托盘没有后台代理。

## 截图

![资源管理器中的 P:](docs/screenshots/explorer.png)

| 匿名分享 | 实名分享 |
| --- | --- |
| ![匿名分享](docs/screenshots/share-anonymous.png) | ![实名分享](docs/screenshots/share-realname.png) |

## 工作原理

```
资源管理器 / 任意 Win32 程序
        |  CreateFile / ReadFile / FindFirstFile ...
        v
WinFsp 内核驱动  ->  PanshFS（Python，用户态）
        |                       |
        |                       +- 元数据：/efast/v1（getinfobypath、dir/list）
        |                       +- 读取：预签名 S3 URL，HTTP Range
        |                       +- 写入：临时文件 -> 单请求/分片上传
        |                       +- 分享：/shared-link/v1 + /eacp/v1
        v
同济 AnyShare（yunpan.tongji.edu.cn）
```

## 本地测试版

- 托盘菜单顶部显示 AnyShare 个人空间的已用容量和总容量。登录后自动挂载，退出登录时自动卸载。使用 **打开云盘** 访问盘符。
- 在 **加密设置 → 添加密钥** 中输入密钥、粘贴完整分享信息，或随机生成密钥。列表只显示名称和遮盖后的预览。选择上传密钥后，可以启用 **新增文件自动加密**。已是 PanshFS 密文的文件会按原样上传。
- 加密只处理文件内容。文件名和扩展名保持原样，资源管理器为云端存放的密文显示锁徽标。有匹配密钥时可以像普通文件一样打开。找不到匹配密钥时，盘符可读取原始密文。
- 在 Windows 11 一级右键菜单的 **PanshFS** 分组，可对单个文件使用 **加密 / 更换密钥**、**解密**、**加密设置** 或 **分享**。加密和解密窗口显示当前匹配密钥或新密钥的名称与遮盖预览。手动确认解密后，会把云端当前版本替换为明文。
- 本机密钥用 Windows DPAPI 保存。删除密钥会停止自动解密相关文件，可用此前复制的密钥重新导入。旧 Vault 目录按普通目录显示，旧 Vault 管理和恢复密钥功能已移除。

## 分享和转存

1. 右键选择 **PanshFS → 分享**。普通文件继续支持匿名和实名分享。加密分享可以选择同一密钥库中的任意密钥，也可以由应用生成分享密钥。复用的密钥也能解锁用同一密钥保护的其他文件。
2. 链接生效后，应用会复制链接及存在的链接访问密码、加密分享密钥。若单文件已有不同的分享密钥，应用会先确认再更换。加密文件夹分享使用随附的加密清单。
3. 接收方在 AnyShare 网页转存文件或整个文件夹后，在 **加密设置 → 添加密钥** 粘贴密钥或完整分享信息，再从 PanshFS 盘符打开。云端副本仍保留密文。文件夹转存应包括加密清单。

AnyShare 网页仍能看到文件名、大小、目录结构和时间戳。PanshFS 的本地缓存和临时文件可能包含解密后的内容。

## 构建及部署

本地测试版面向 Windows 11 x64，使用 Python 3.11、WinFsp 2.2、Visual Studio C++ x64 生成工具和 Windows SDK。当前 fork 未发布 Release。

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt 'pyinstaller>=6.3,<7'
.venv\Scripts\python.exe -m unittest discover -s tests -p 'test*.py' -v
.venv\Scripts\python.exe -m PyInstaller --noconfirm PanshFS.spec
.\build-explorer.ps1 -SignForLocalTesting
.\deploy-local.ps1
```

部署脚本会将测试版安装到 `%LOCALAPPDATA%\Programs\PanshFS Test`，在开始菜单添加 **PanshFS 测试版**，并启动托盘和 `P:` 盘。首次安装 Explorer 扩展需要管理员批准，以信任本地签名证书和注册锁徽标。安装后，如果原有资源管理器窗口还没有更新，重开该窗口。

仅运行源码可使用 `.venv\Scripts\python.exe panshfs_main.py --tray`。Windows 11 一级菜单使用本地部署的应用和扩展。用 `.\install-explorer.ps1 -Uninstall` 可以移除扩展注册。

## 开发

| 文件 | 用途 |
| --- | --- |
| `panshfs.py` | WinFsp 文件系统及上传策略 |
| `pansh_keys.py`、`keys_dialog.py` | 本地密钥库和加密设置 |
| `pansh_crypt.py`、`pansh_content.py` | 分块加密格式、密文识别和密钥匹配 |
| `pansh_share_crypt.py`、`pansh_manifests.py` | 加密分享和转存后的密钥读取 |
| `pansh_file_operations.py`、`file_crypto_dialog.py` | 加密、更换密钥和手动解密 |
| `panshfs_tray.py`、`shell/` | 托盘和 Windows 11 一级菜单、锁徽标 |

## 品牌

Logo：[docs/logo.svg](docs/logo.svg) / [docs/logo.png](docs/logo.png)。
Banner：[docs/banner.png](docs/banner.png)。提示词：
[docs/branding-prompts.md](docs/branding-prompts.md)。应用图标 `panshfs.ico` 由同一个标记生成。

## 许可证

MIT — 见 [LICENSE](LICENSE)。第三方声明（包括 WinFsp 的 FLOSS exception 署名和 pystray 的 LGPL 合规）在 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。

依赖：WinFsp（GPLv3 + FLOSS exception；安装器安装，离线包内置未修改的官方 MSI）、
winfspy（BSD）、Pansh（MIT）、pystray（LGPLv3）、httpx（BSD-3-Clause）、Pillow（HPND）。

## 免责声明

非官方项目，与同济大学或 AISHU 无隶属或背书关系。使用风险自负，并遵守你所在组织的数据安全规定；不要用它绕过受保护文档的 DLP 控制。

## 致谢

- [Pansh / PanCLI](https://github.com/Fucov/PanCLI) — AnyShare API 和登录。
- [WinFsp](https://github.com/winfsp/winfsp) — Windows 文件系统框架。
