# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_data_files

root = Path(SPECPATH).resolve().parent
icon = str(root / "panshfs.ico")
pansh_datas, pansh_bins, pansh_hidden = collect_all("pansh")
wf_datas, wf_bins, wf_hidden = collect_all("winfspy", filter_submodules=lambda name: not name.startswith("winfspy.tests"))

datas = [(icon, ".")] + pansh_datas + wf_datas + collect_data_files("certifi")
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
    [str(root / "panshfs_main.py")],
    pathex=[str(root)],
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
    icon=icon,
    manifest=str(Path(SPECPATH) / "panshfs.manifest"),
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
