"""Vault lifecycle helpers: init / unlock / lock / change password on AnyShare."""
from __future__ import annotations

import logging
import os
import tempfile
import time
from pathlib import Path

import httpx

import pansh_crypt as pc
import pansh_paths
from pansh_api import PanshAPI

VAULT_DIR_NAME = os.environ.get("PANSHFS_VAULT_DIR", pc.VAULT_DIR_NAME)


def config_remote(api: PanshAPI) -> str:
    return f"{api.home}/{VAULT_DIR_NAME}/{pc.VAULT_FILE}"


def vault_root_remote(api: PanshAPI) -> str:
    return f"{api.home}/{VAULT_DIR_NAME}"


def load_config(api: PanshAPI) -> pc.VaultConfig | None:
    try:
        info = api.resolve(config_remote(api))
    except FileNotFoundError:
        return None
    docid = info.get("docid")
    if not docid:
        return None
    url = api.download_url(docid)
    resp = httpx.get(url, verify=False, timeout=30, follow_redirects=True)
    resp.raise_for_status()
    return pc.VaultConfig.from_bytes(resp.content)


def save_config(api: PanshAPI, config: pc.VaultConfig) -> None:
    """Create the Vault folder if needed and upload/update the config file."""
    root = vault_root_remote(api)
    try:
        api.resolve(root)
    except FileNotFoundError:
        home_info = api.resolve(api.home)
        api.create_dir(home_info["docid"], VAULT_DIR_NAME)
    existing = None
    try:
        existing = api.resolve(config_remote(api))
    except FileNotFoundError:
        existing = None

    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / pc.VAULT_FILE
        path.write_bytes(config.to_bytes())
        if existing and existing.get("docid"):
            api.upload(str(path), None, None, existing_docid=existing["docid"], rev=existing.get("rev"))
        else:
            root_info = api.resolve(root)
            api.upload(str(path), root_info["docid"], pc.VAULT_FILE)


def init_vault(api: PanshAPI, password: str, *, data_dir: Path | str | None = None,
               kdf: dict | None = None) -> tuple[pc.Vault, str]:
    data_dir = Path(data_dir or pansh_paths.DATA_DIR)
    if load_config(api) is not None:
        raise pc.CryptError("保险库已经初始化")
    vault, recovery = pc.Vault.create(password, kdf=kdf)
    save_config(api, vault.config)
    pc.save_dpapi_cache(vault, data_dir)
    return vault, recovery


def unlock_vault(api: PanshAPI, password: str, *,
                 data_dir: Path | str | None = None) -> pc.Vault:
    data_dir = Path(data_dir or pansh_paths.DATA_DIR)
    config = load_config(api)
    if config is None:
        raise pc.CryptError("保险库尚未初始化")
    vault = pc.Vault.unlock(config, password)
    pc.save_dpapi_cache(vault, data_dir)
    return vault


def unlock_vault_with_recovery(api: PanshAPI, recovery_text: str, new_password: str,
                               *, data_dir: Path | str | None = None) -> pc.Vault:
    data_dir = Path(data_dir or pansh_paths.DATA_DIR)
    config = load_config(api)
    if config is None:
        raise pc.CryptError("保险库尚未初始化")
    old = pc.Vault.unlock_with_recovery(config, recovery_text)
    new_config = old.change_password(new_password)
    save_config(api, new_config)
    vault = pc.Vault(old.mk, new_config)
    pc.save_dpapi_cache(vault, data_dir)
    return vault


def change_password(api: PanshAPI, old_password: str, new_password: str,
                    *, data_dir: Path | str | None = None) -> pc.Vault:
    data_dir = Path(data_dir or pansh_paths.DATA_DIR)
    config = load_config(api)
    if config is None:
        raise pc.CryptError("保险库尚未初始化")
    vault = pc.Vault.unlock(config, old_password)
    new_config = vault.change_password(new_password)
    save_config(api, new_config)
    vault.config = new_config
    pc.save_dpapi_cache(vault, data_dir)
    return vault


def lock_vault(data_dir: Path | str | None = None) -> None:
    pc.clear_dpapi_cache(Path(data_dir or pansh_paths.DATA_DIR))


def try_cached_unlock(config: pc.VaultConfig,
                      data_dir: Path | str | None = None) -> pc.Vault | None:
    return pc.load_dpapi_cache(config, Path(data_dir or pansh_paths.DATA_DIR))
