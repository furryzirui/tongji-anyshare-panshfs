"""Helpers for encrypted sharing of PanshFS vault items.

Sender side:
  - folder: build an encrypted manifest (.panshfs-share.json) inside the folder
  - file:   add a share slot to the ciphertext header and re-upload the file
Receiver side:
  - detect and unlock either form with the independent share password
"""
from __future__ import annotations

import base64
import json
import os
import tempfile
import time
from pathlib import Path

import httpx

import pansh_crypt as pc
import pansh_vault as pv
from pansh_api import PanshAPI


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def split_vault_path(api: PanshAPI, path: str) -> list[str] | None:
    """Return plaintext components starting with the Vault dir name, or None."""
    home = api.home
    raw = (path or "").strip().strip('"')
    if len(raw) >= 2 and raw[1] == ":":
        rest = raw[2:].replace("\\", "/").strip("/")
    else:
        raw = raw.replace("\\", "/").strip("/")
        if raw == home:
            rest = ""
        elif raw.startswith(home + "/"):
            rest = raw[len(home) + 1:]
        else:
            rest = raw
    parts = [p for p in rest.split("/") if p]
    if parts and parts[0].lower() == pv.VAULT_DIR_NAME.lower():
        return parts
    return None


def is_vault_path(api: PanshAPI, path: str) -> bool:
    return split_vault_path(api, path) is not None


def resolve_vault_target(api: PanshAPI, path: str) -> tuple[dict, list[str], str]:
    """Resolve a plaintext vault path to (server info, plaintext parts, server remote path)."""
    parts = split_vault_path(api, path)
    if parts is None:
        raise pc.CryptError("不是保险库路径")
    remote = f"{api.home}/{pv.VAULT_DIR_NAME}"
    if len(parts) > 1:
        vault = load_unlocked_vault(api)
        remote += "/" + "/".join(vault.encrypt_name(p) for p in parts[1:])
    info = api.resolve(remote)
    return info, parts, remote


def load_unlocked_vault(api: PanshAPI, data_dir: Path | str | None = None) -> pc.Vault:
    config = pv.load_config(api)
    if config is None:
        raise pc.CryptError("保险库尚未初始化")
    vault = pv.try_cached_unlock(config, data_dir)
    if vault is None:
        raise pc.CryptError("保险库已锁定，请先在托盘的“保险库…”中解锁")
    return vault


# ---------- sender side ----------

def _fetch_header(api: PanshAPI, vault: pc.Vault, docid: str) -> pc.FileHeader:
    url = api.download_url(docid)
    resp = httpx.get(url, headers={"Range": f"bytes=0-{pc.HEADER_SIZE - 1}"},
                     verify=False, timeout=60, follow_redirects=True)
    if resp.status_code == 206:
        data = resp.content
    elif resp.status_code == 200:
        data = resp.content[:pc.HEADER_SIZE]
    else:
        resp.raise_for_status()
        data = b""
    return vault.parse_header(data)


def build_folder_manifest(api: PanshAPI, vault: pc.Vault, folder_docid: str,
                          folder_plain_name: str) -> dict:
    entries: list[dict] = []
    dirs: list[str] = []

    def walk(docid: str, cipher_prefix: str, plain_prefix: str) -> None:
        data = api.list_dir(docid)
        for d in data.get("dirs", []):
            sname = d.get("name", "")
            pname = vault.decrypt_name(sname)
            rel_c = f"{cipher_prefix}/{sname}" if cipher_prefix else sname
            rel_p = f"{plain_prefix}/{pname}" if plain_prefix else pname
            dirs.append(rel_p)
            walk(d["docid"], rel_c, rel_p)
        for f in data.get("files", []):
            sname = f.get("name", "")
            if sname in (pc.SHARE_MANIFEST, pc.VAULT_FILE):
                continue
            pname = vault.decrypt_name(sname)
            header = _fetch_header(api, vault, f["docid"])
            rel_c = f"{cipher_prefix}/{sname}" if cipher_prefix else sname
            rel_p = f"{plain_prefix}/{pname}" if plain_prefix else pname
            entries.append({
                "cipher_path": rel_c,
                "path": rel_p,
                "size": header.plaintext_size,
                "chunk_size": header.chunk_size,
                "total_chunks": header.total_chunks,
                "content_key": _b64(header.content_key),
                "file_id": _b64(header.file_id),
                "header_nonce": _b64(header.header_nonce),
            })

    walk(folder_docid, "", "")
    return {
        "version": 1,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "root_name": folder_plain_name,
        "dirs": dirs,
        "entries": entries,
    }


def upload_manifest(api: PanshAPI, folder_docid: str, blob: bytes) -> str:
    existing = None
    for f in api.list_dir(folder_docid).get("files", []):
        if f.get("name") == pc.SHARE_MANIFEST:
            existing = f
            break
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / pc.SHARE_MANIFEST
        path.write_bytes(blob)
        if existing and existing.get("docid"):
            api.upload(str(path), None, None,
                       existing_docid=existing["docid"], rev=existing.get("rev"))
        else:
            api.upload(str(path), folder_docid, pc.SHARE_MANIFEST)
    return existing.get("docid", "") if existing else ""


def prepare_folder_share(api: PanshAPI, vault: pc.Vault, folder_docid: str,
                         folder_plain_name: str, share_password: str) -> dict:
    if len(share_password) < 8:
        raise pc.CryptError("加密分享密码至少 8 个字符")
    manifest = build_folder_manifest(api, vault, folder_docid, folder_plain_name)
    blob = pc.encrypt_manifest(manifest, share_password)
    upload_manifest(api, folder_docid, blob)
    return manifest


def _download_ciphertext(api: PanshAPI, docid: str, dest: Path) -> None:
    url = api.download_url(docid)
    with httpx.stream("GET", url, verify=False, timeout=httpx.Timeout(120.0, connect=15.0),
                      follow_redirects=True) as resp:
        resp.raise_for_status()
        with open(dest, "wb") as fh:
            for chunk in resp.iter_bytes(1 << 20):
                fh.write(chunk)


def prepare_file_share(api: PanshAPI, vault: pc.Vault, docid: str, rev: str,
                       plaintext_name: str, share_password: str) -> tuple[str, str]:
    """Add a share slot to the file header and re-upload it. Returns (docid, rev)."""
    if len(share_password) < 8:
        raise pc.CryptError("加密分享密码至少 8 个字符")
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "cipher.bin"
        dst = Path(td) / "cipher_shared.bin"
        _download_ciphertext(api, docid, src)
        pc.patch_share_slot(src, dst, vault.mk, share_password, plaintext_name)
        new_docid, new_rev = api.upload(str(dst), None, None, existing_docid=docid, rev=rev)
    return new_docid, new_rev


# ---------- receiver side ----------

def inspect_file_header(header_bytes: bytes) -> bool:
    """True if the header carries an encrypted-share slot."""
    if len(header_bytes) < pc.HEADER_SIZE or header_bytes[:8] != pc.MAGIC:
        return False
    try:
        pc.parse_base_prefix(header_bytes)
        salt, _kdf, _nonce, ct = pc._parse_share_fields(header_bytes)
    except Exception:
        return False
    return any(salt) and any(ct)


def fetch_item_header(session, item) -> bytes:
    """Fetch the first HEADER_SIZE bytes of a shared file (recipient side)."""
    import pansh_link as pl
    auth = pl.get_download_auth(session, item)
    headers = dict(auth.headers)
    headers["Range"] = f"bytes=0-{pc.HEADER_SIZE - 1}"
    resp = httpx.get(auth.url, headers=headers, verify=False, timeout=60, follow_redirects=True)
    if resp.status_code == 206:
        return resp.content
    if resp.status_code == 200:
        return resp.content[:pc.HEADER_SIZE]
    resp.raise_for_status()
    return b""


def folder_manifest_item(children: list) -> object | None:
    for item in children:
        if getattr(item, "is_dir", False):
            continue
        if getattr(item, "display_name", "") == pc.SHARE_MANIFEST or getattr(item, "name", "") == pc.SHARE_MANIFEST:
            return item
    return None


def find_entry(manifest: dict, cipher_rel_path: str) -> dict | None:
    for entry in manifest.get("entries", []):
        if entry.get("cipher_path") == cipher_rel_path:
            return entry
    return None


def entry_params(entry: dict) -> dict:
    return {
        "content_key": _unb64(entry["content_key"]),
        "header_nonce": _unb64(entry["header_nonce"]),
        "chunk_size": int(entry["chunk_size"]),
        "plaintext_size": int(entry["size"]),
        "total_chunks": int(entry["total_chunks"]),
    }


def decrypt_downloaded_file(cipher_path: str | Path, dest_path: str | Path,
                            entry: dict) -> int:
    return pc.decrypt_file_with_params(cipher_path, dest_path, **entry_params(entry))


def decrypt_single_file(cipher_path: str | Path, dest_path: str | Path,
                        share_password: str) -> tuple[int, str]:
    return pc.decrypt_file_with_share(cipher_path, dest_path, share_password)
