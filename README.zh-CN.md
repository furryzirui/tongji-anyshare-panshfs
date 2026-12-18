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

## 功能

- `P:` 读写盘符；按需下载；大文件用 HTTP Range。
- 5 GiB 以下单请求上传；以上 200 MiB 分片。
- 托盘：挂载/卸载、打开盘符/网页版、分享、清空缓存。
- 分享窗：
  - 共享给任意用户（匿名、外部）：密码、预览/下载/上传权限。
  - 共享给指定用户（实名、校内）：用户搜索和部门树，统一权限档。
  - 有效期：1 / 7 / 30 天、永久或自定义日期。
- `P:\` 文件和文件夹的资源管理器右键菜单（经典“显示更多选项”）。
- 返回链接前会先校验；`202` 表示审批已提交。
- `P:` 总容量/剩余按 AnyShare 配额接口显示（例如 100 GiB）。
- 托盘分享链接下载器：粘贴 AnyShare 链接，列出文件/文件夹、HTTP Range 断点续传、支持带访问密码的链接、自动解密加密分享。
- 保险库（`P:\Vault\`）：客户端透明加密（AES-256-GCM 分块、AES-256-SIV 文件名、Argon2id、DPAPI 自动解锁）；服务端只存密文。
- 加密分享：用独立的加密分享密码（与 AnyShare 链接访问密码分开）分享保险库里的文件/文件夹，接收端用 PanshFS 下载器解密。

## 下载

从 [Releases](https://github.com/fibriformSyrup/tongji-anyshare-panshfs/releases/latest) 下载安装包：

- **`PanshFS-Setup-Online.exe`** — 安装时下载 WinFsp。
- **`PanshFS-Setup-Offline.exe`** — 内置 WinFsp 2.2.26323（无需联网）。

如果 GitHub 不可达（部分校园网），请用离线包；在线版会从 WinFsp 的 GitHub Release 下载。

支持：**Windows 10 22H2+ / Windows 11 x64**。不支持 ARM64 和 x86（winfspy 没有 ARM64 轮子）。安装器按当前用户安装，只有 WinFsp 需要一次 UAC。安装后用同济账号登录，`P:` 就会出现；托盘和资源管理器菜单也就绪。

Windows 11 的分享菜单在 **“显示更多选项”** 下。

## 从源码运行（开发者）

### 要求

- Windows 10/11 x64
- [WinFsp](https://winfsp.dev/) 2.2+（驱动；GPLv3 + FLOSS exception）
- Python 3.11

### 安装

```bash
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
```

可选的资源管理器菜单：

```powershell
powershell -ExecutionPolicy Bypass -File install-share-menu.ps1
```

用 `uninstall-share-menu.ps1` 移除。

### 运行

```bash
.venv\Scripts\python panshfs_main.py --tray    # 托盘 + 自动挂载
.venv\Scripts\python panshfs_main.py --fs      # 前台文件系统
.venv\Scripts\python panshfs_main.py --share "P:\file.zip"
.venv\Scripts\python panshfs_main.py --login
```

首次运行会打开 GUI 登录同济账号；不需要 Pansh CLI 登录。已有的 Pansh profile 会自动导入。

## 分享

- 在 `P:` 上右键文件/文件夹 → 显示更多选项 → **PanshFS 分享…**
- 或托盘 → **分享…**
- 或命令行：

```bash
python pansh_share.py "P:\file.zip" --days 7
python pansh_share.py "P:\file.zip" --permanent --password 1234
python pansh_share.py "P:\file.zip" --realname --to department:<id> --days 30
python pansh_share.py --delete <link_id>
```

## 链接下载器

托盘 → **解析分享链接…**（或 `PanshFS.exe --link-dl "<url>"`）：

- 支持 `https://yunpan.tongji.edu.cn/link/<id>` 链接（文件或文件夹）。
- 带访问密码的链接会提示输入 AnyShare 访问密码。
- 流式写入 `.part`，用 HTTP Range 断点续传；支持超过 5 GiB 的文件（5 GiB 限制只在上传单请求路径）。
- 加密分享会提示输入独立的 **加密分享密码**。

## 加密保险库

1. 托盘 → **保险库…** → 设置口令完成初始化。恢复密钥只显示一次，请离线保存。
2. `P:\Vault\` 下的文件和文件夹在本机加密后再上传；服务端看到的是密文文件名（`*.pfs`）和密文内容。
3. 本机通过 Windows DPAPI 自动解锁；**锁定** 会删除本机 DPAPI 缓存。忘记口令可用恢复密钥重置。
4. 加密分享：在 `P:\Vault\` 内右键文件/文件夹 → **PanshFS 分享…** → 设置独立的 **加密分享密码**（至少 8 位）。链接标题使用通用名（`加密分享`）。接收端用 PanshFS 链接下载器打开链接并输入加密分享密码即可解密。
   - 文件夹分享会在该目录写入加密清单 `.panshfs-share.json`。
   - 单文件分享会在文件头写入分享槽并重新上传该文件（大文件会提示；建议大文件用文件夹分享）。

安全说明：

- 加密分享密码 **不能** 用 AnyShare 链接访问密码：AnyShare 服务端知道链接密码，那样服务端就能解密。分享窗里两个密码是分开的字段。
- 服务端仍能看到元数据（密文大小、文件数量、时间戳、目录结构）。口令和恢复密钥都丢失则数据无法恢复。DPAPI 只防离线拷盘/其他 Windows 用户，不防同一用户会话里的恶意程序。
- 本机缓存/临时目录（`%LOCALAPPDATA%\PanshFS\data`）在文件打开期间仍会存放明文。

## 故障排查

- **找不到 WinFsp**：安装 WinFsp 2.2+，必要时重启。
- **401 / 登录错误**：托盘 → **登录…**，或运行 `python panshfs_main.py --login`。
- **右键菜单不见了**：Windows 11 在 **“显示更多选项”** 下；重新运行安装器即可。菜单只对 `P:` 生效。
- **分享返回 “not active”**：校园限流或审批；等一分钟或看网页版。`202` 表示审批已提交。
- **大文件写入慢**：上传 API 会替换整个文件；第一次写入会先下载。

## 开发

```
pansh_paths.py      数据/日志路径、挂载点、停止事件
pansh_auth.py       进程内同济登录/续期（应用自有凭据）
pansh_api.py        Pansh API 客户端 + 认证续期
pansh_share.py      分享链接 API 层 + CLI
pansh_link.py       分享链接解析 + Range 下载器
pansh_crypt.py      保险库加密格式（AES-GCM/AES-SIV/Argon2id/DPAPI）
pansh_vault.py      保险库生命周期（初始化/解锁/改口令）
pansh_share_crypt.py 加密分享清单 + 分享槽
panshfs.py          WinFsp 文件系统（P:，含保险库路径映射）
panshfs_tray.py     系统托盘
login_dialog.py     首次运行 GUI 登录
share_dialog.py     独立分享窗
link_download_dialog.py  分享链接下载器窗口
vault_dialog.py     保险库管理窗口
panshfs_main.py     单入口（--fs/--tray/--share/--link-dl/--vault/--login/--stop）
PanshFS.spec        PyInstaller onedir 配置
installer.iss       Inno Setup 安装器（在线/离线）
build.ps1           构建冻结版和两个安装包
```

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
