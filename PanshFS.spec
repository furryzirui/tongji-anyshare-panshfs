# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all, collect_data_files

pansh_datas, pansh_bins, pansh_hidden = collect_all("pansh")
wf_datas, wf_bins, wf_hidden = collect_all("winfspy", filter_submodules=lambda name: not name.startswith("winfspy.tests"))

datas = [("panshfs.ico", ".")] + pansh_datas + wf_datas + collect_data_files("certifi")
binaries = pansh_bins + wf_bins
hiddenimports = pansh_hidden + wf_hidden + [
    "_cffi_backend",
    "winfspy.plumbing._bindings",
    "pystray._win32",
    "truststore",
    "argon2",
    "argon2.low_level",
]

a = Analysis(
    ["panshfs_main.py"],
    pathex=["."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=["pytest", "tkinter.test"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="PanshFS",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon="panshfs.ico",
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="PanshFS",
)
