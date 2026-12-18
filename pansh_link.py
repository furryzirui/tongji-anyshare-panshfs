"""AnyShare share-link resolver and downloader.

Implements the anonymous-link flow used by the AnyShare web client:

    GET  /api/shared-link/v1/links/{id}       -> link metadata (no auth)
    GET  /link/{id}                            -> 302 + link_token cookie (or password form)
    POST /link                                 -> password form -> 302 + link_token cookie
    GET  /api/efast/v1/entry-item              -> shared root item(s)
    POST /api/efast/v1/dir/list                -> folder children
    POST /api/eacp/v1/perm1/check              -> download permission
    POST /api/efast/v1/file/osdownload         -> signed download request
    GET  <signed url>  (Range supported)       -> file bytes
"""
from __future__ import annotations

import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable
from urllib.parse import parse_qs, urlparse

import httpx

BASE = "https://yunpan.tongji.edu.cn"
LINK_HOST = "yunpan.tongji.edu.cn"
LINK_ID_RE = re.compile(r"^AA[0-9A-Fa-f]{32}$")
DEFAULT_TIMEOUT = httpx.Timeout(30.0, connect=15.0)
DOWNLOAD_TIMEOUT = httpx.Timeout(120.0, connect=15.0, write=30.0, read=120.0)
CHUNK = 1 << 20  # 1 MiB


class LinkError(RuntimeError):
    def __init__(self, message: str, *, code=None, status=None):
        super().__init__(message)
        self.code = code
        self.status = status


class LinkPasswordRequired(LinkError):
    pass


class LinkPasswordWrong(LinkError):
    pass


class LinkExpired(LinkError):
    pass


class LinkCancelled(LinkError):
    pass


@dataclass(frozen=True)
class ParsedLink:
    link_id: str
    url: str
    kind: str = "anonymous"
    item_id: str = ""
    item_type: str = ""


@dataclass(frozen=True)
class LinkInfo:
    link_id: str
    title: str
    expires_at: str
    password_required: bool
    item_type: str
    kind: str
    raw: dict = field(default_factory=dict)


@dataclass
class LinkItem:
    docid: str
    name: str
    is_dir: bool
    size: int = 0
    rev: str = ""
    modified: int = 0
    rel_path: str = ""

    @property
    def display_name(self) -> str:
        return self.name.split("\\")[-1]


@dataclass
class LinkSession:
    link_id: str
    token: str
    client: httpx.Client

    def headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def close(self) -> None:
        try:
            self.client.close()
        except Exception:
            pass


@dataclass(frozen=True)
class DownloadAuth:
    method: str
    url: str
    headers: dict


def _normalize_name(name: str) -> str:
    return (name or "").replace("\\", "/").rstrip("/").split("/")[-1]


def parse_link(value: str) -> ParsedLink:
    """Accept a full AnyShare link URL (or bare link id)."""
    raw = (value or "").strip().strip('"').strip("'")
    if LINK_ID_RE.match(raw):
        return ParsedLink(raw, f"{BASE}/link/{raw}")
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise LinkError("请输入完整的分享链接（https://yunpan.tongji.edu.cn/link/...）")
    if parsed.netloc.lower() != LINK_HOST:
        raise LinkError("只支持 yunpan.tongji.edu.cn 的分享链接")
    path = parsed.path.rstrip("/")
    m = re.search(r"/link/([^/]+)$", path)
    if not m:
        raise LinkError("无法从链接中识别分享 ID")
    link_id = m.group(1)
    if not LINK_ID_RE.match(link_id):
        raise LinkError("分享 ID 格式不正确")
    qs = parse_qs(parsed.query)
    kind = (qs.get("type") or ["anonymous"])[0] or "anonymous"
    return ParsedLink(
        link_id=link_id,
        url=f"{BASE}/link/{link_id}",
        kind=kind,
        item_id=(qs.get("item_id") or [""])[0],
        item_type=(qs.get("item_type") or [""])[0],
    )


def get_link_info(link_id: str) -> LinkInfo:
    try:
        resp = httpx.get(f"{BASE}/api/shared-link/v1/links/{link_id}", timeout=20)
    except httpx.HTTPError as exc:
        raise LinkError(f"无法连接 AnyShare：{exc}") from exc
    if resp.status_code != 200:
        raise LinkExpired("分享链接不存在或已过期", status=resp.status_code)
    try:
        data = resp.json() or {}
    except Exception as exc:
        raise LinkError("分享链接返回内容无法解析") from exc
    item = data.get("item") or {}
    info = LinkInfo(
        link_id=link_id,
        title=data.get("title") or "",
        expires_at=data.get("expires_at") or "",
        password_required=bool(data.get("password_required")),
        item_type=item.get("type") or "",
        kind=data.get("type") or "anonymous",
        raw=data,
    )
    if _is_expired(info.expires_at):
        raise LinkExpired("分享链接已过期")
    return info


def _is_expired(expires_at: str) -> bool:
    if not expires_at:
        return False
    # "2026-12-25T00:31:44+08:00" or "1970-01-01T00:00:00Z" (permanent)
    if expires_at.startswith("1970-01-01"):
        return False
    try:
        from datetime import datetime
        text = expires_at.replace("Z", "+00:00")
        moment = datetime.fromisoformat(text)
        now = datetime.now(moment.tzinfo)
        return moment < now
    except Exception:
        return False


def _token_from_cookies(cookies, link_id: str) -> str:
    key = f"link_token:{link_id}"
    try:
        value = cookies.get(key)
        if value:
            return value
    except Exception:
        pass
    try:
        for k, v in cookies.items():
            if k == key and v:
                return v
    except Exception:
        pass
    return ""


def obtain_token(link_id: str, password: str | None = None) -> LinkSession:
    """Resolve a link token (and cookie jar) for the anonymous link."""
    client = httpx.Client(follow_redirects=False, timeout=DEFAULT_TIMEOUT)
    try:
        resp = client.get(f"{BASE}/link/{link_id}")
    except httpx.HTTPError as exc:
        client.close()
        raise LinkError(f"无法连接 AnyShare：{exc}") from exc

    token = _token_from_cookies(resp.cookies, link_id)
    if not token:
        token = _token_from_cookies(client.cookies, link_id)
    if token:
        return LinkSession(link_id, token, client)

    if resp.status_code == 200 and "<form" in resp.text and 'action="/link"' in resp.text:
        if not password:
            client.close()
            raise LinkPasswordRequired("该分享链接需要访问密码")
        fields = _form_fields(resp.text)
        fields.update({
            "id": link_id,
            "type": fields.get("type") or "anonymous",
            "password": password,
        })
        try:
            posted = client.post(f"{BASE}/link", data=fields)
        except httpx.HTTPError as exc:
            client.close()
            raise LinkError(f"提交访问密码失败：{exc}") from exc
        token = _token_from_cookies(posted.cookies, link_id)
        if not token:
            token = _token_from_cookies(client.cookies, link_id)
        if token:
            return LinkSession(link_id, token, client)
        client.close()
        raise LinkPasswordWrong("访问密码不正确")

    # Some deployments redirect straight to the SPA when no password is needed.
    if resp.status_code in (301, 302, 303, 307, 308):
        loc = resp.headers.get("location") or ""
        if "password_required=true" in loc:
            client.close()
            if not password:
                raise LinkPasswordRequired("该分享链接需要访问密码")
            raise LinkPasswordWrong("访问密码不正确")
        client.close()
        raise LinkError("未能从分享链接获取访问令牌")
    client.close()
    if resp.status_code == 404:
        raise LinkExpired("分享链接不存在或已过期", status=404)
    raise LinkError(f"打开分享链接失败（HTTP {resp.status_code}）", status=resp.status_code)


def _form_fields(html: str) -> dict:
    """Extract small hidden fields from the password form (skip huge logo data)."""
    fields: dict[str, str] = {}
    for m in re.finditer(r"<input[^>]*>", html, re.I):
        tag = m.group(0)
        name_m = re.search(r'name="([^"]+)"', tag)
        if not name_m:
            continue
        name = name_m.group(1)
        if name in ("logo", "favicon", "theme", "product"):
            continue
        val_m = re.search(r'value="([^"]*)"', tag)
        fields[name] = val_m.group(1) if val_m else ""
    return fields


def _api(session: LinkSession, method: str, path: str, **kwargs) -> httpx.Response:
    headers = dict(kwargs.pop("headers", None) or {})
    headers.update(session.headers())
    try:
        resp = session.client.request(method, f"{BASE}{path}", headers=headers, **kwargs)
    except httpx.HTTPError as exc:
        raise LinkError(f"请求失败：{exc}") from exc
    if resp.status_code == 401:
        raise LinkError("分享链接访问令牌已过期，请重新解析", status=401)
    return resp


def _check(resp: httpx.Response, what: str) -> None:
    if resp.status_code >= 400:
        cause = ""
        try:
            data = resp.json()
            cause = data.get("cause") or data.get("message") or ""
        except Exception:
            cause = (resp.text or "")[:200]
        raise LinkError(f"{what}失败：{cause or resp.status_code}", status=resp.status_code)


def _item_from_root(raw: dict) -> LinkItem:
    is_dir = (raw.get("type") or "").lower() in ("folder", "dir")
    modified = _parse_modified(raw.get("modified_at") or raw.get("modified"))
    return LinkItem(
        docid=raw.get("id") or raw.get("docid") or "",
        name=_normalize_name(raw.get("name") or ""),
        is_dir=is_dir,
        size=0 if is_dir else int(raw.get("size") or 0),
        rev=raw.get("rev") or "",
        modified=modified,
    )


def _parse_modified(value) -> int:
    if not value:
        return 0
    if isinstance(value, (int, float)):
        v = int(value)
        return v * 1_000_000 if v < 10**12 else v
    try:
        from datetime import datetime
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return int(moment.timestamp() * 1_000_000)
    except Exception:
        return 0


def list_root(session: LinkSession) -> list[LinkItem]:
    resp = _api(session, "GET", "/api/efast/v1/entry-item")
    _check(resp, "读取分享内容")
    data = resp.json()
    if isinstance(data, dict):
        data = [data]
    return [_item_from_root(x) for x in (data or []) if isinstance(x, dict)]


def list_dir(session: LinkSession, docid: str) -> list[LinkItem]:
    resp = _api(session, "POST", "/api/efast/v1/dir/list", json={"docid": docid, "attr": False})
    _check(resp, "读取分享目录")
    data = resp.json() or {}
    items: list[LinkItem] = []
    for raw in data.get("dirs") or []:
        items.append(LinkItem(
            docid=raw.get("docid") or raw.get("id") or "",
            name=_normalize_name(raw.get("name") or ""),
            is_dir=True,
            rev=raw.get("rev") or "",
            modified=_parse_modified(raw.get("modified") or raw.get("modified_at")),
        ))
    for raw in data.get("files") or []:
        items.append(LinkItem(
            docid=raw.get("docid") or raw.get("id") or "",
            name=_normalize_name(raw.get("name") or ""),
            is_dir=False,
            size=int(raw.get("size") or 0),
            rev=raw.get("rev") or "",
            modified=_parse_modified(raw.get("modified") or raw.get("modified_at")),
        ))
    return items


def list_tree(session: LinkSession, roots: Iterable[LinkItem],
              on_progress: Callable[[str], None] | None = None) -> list[LinkItem]:
    """Flatten a shared folder tree into files with rel_path set."""
    out: list[LinkItem] = []
    seen: set[str] = set()

    def walk(item: LinkItem, prefix: str) -> None:
        if item.docid in seen:
            return
        seen.add(item.docid)
        if item.is_dir:
            if on_progress:
                on_progress(prefix + item.name)
            try:
                children = list_dir(session, item.docid)
            except LinkError:
                raise
            for child in children:
                walk(child, prefix + item.name + "/")
        else:
            item.rel_path = prefix + item.name
            out.append(item)

    for root in roots:
        walk(root, "")
    return out


def check_download(session: LinkSession, docid: str) -> bool:
    resp = _api(session, "POST", "/api/eacp/v1/perm1/check",
                json={"docid": docid, "perm": "download"})
    if resp.status_code != 200:
        return False
    try:
        return int((resp.json() or {}).get("result", 1)) == 0
    except Exception:
        return False


def get_download_auth(session: LinkSession, item: LinkItem) -> DownloadAuth:
    body = {
        "docid": item.docid,
        "savename": item.display_name,
        "usehttps": True,
        "rev": item.rev,
    }
    resp = _api(session, "POST", "/api/efast/v1/file/osdownload", json=body)
    _check(resp, "获取下载地址")
    try:
        data = resp.json() or {}
        auth = data.get("authrequest") or []
        method, url = auth[0], auth[1]
        headers = {}
        for raw in auth[2:]:
            key, _, value = str(raw).partition(": ")
            if key and value:
                headers[key] = value
        return DownloadAuth(method=method, url=url, headers=headers)
    except Exception as exc:
        raise LinkError("下载地址返回格式异常") from exc


def _sanitize_component(name: str) -> str:
    name = name.replace("\\", "/").split("/")[-1]
    name = re.sub(r'[<>:"|?*\x00-\x1f]', "_", name).strip().rstrip(".")
    if not name or name in (".", ".."):
        name = "_"
    return name


def _safe_rel_path(rel_path: str) -> Path:
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    if not parts:
        raise LinkError("文件名为空")
    return Path(*[_sanitize_component(p) for p in parts])


def resolve_conflict(dest: Path, policy: str = "rename") -> Path | None:
    """Return the final path to write, or None to skip."""
    if not dest.exists():
        return dest
    if policy == "overwrite":
        return dest
    if policy == "skip":
        return None
    stem, suffix = dest.stem, dest.suffix
    for i in range(1, 10000):
        candidate = dest.with_name(f"{stem} ({i}){suffix}")
        if not candidate.exists():
            return candidate
    raise LinkError("无法为同名文件生成新名称")


def download_file(
    session: LinkSession,
    item: LinkItem,
    dest: Path,
    *,
    progress: Callable[[int, int], None] | None = None,
    cancel: threading.Event | None = None,
    retries: int = 4,
) -> Path:
    """Stream a shared file to *dest* with Range resume and URL re-signing."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    total = int(item.size or 0)
    last_error: Exception | None = None

    for attempt in range(retries):
        if cancel and cancel.is_set():
            raise LinkCancelled("已取消")
        existing = part.stat().st_size if part.exists() else 0
        if existing > total > 0:
            try:
                part.unlink()
            except OSError:
                pass
            existing = 0
        if total and existing == total:
            os.replace(part, dest)
            return dest

        auth = get_download_auth(session, item)
        headers = dict(auth.headers)
        if existing:
            headers["Range"] = f"bytes={existing}-"
        try:
            with httpx.stream(auth.method, auth.url, headers=headers,
                              follow_redirects=True, verify=False,
                              timeout=DOWNLOAD_TIMEOUT) as resp:
                if resp.status_code == 403:
                    last_error = LinkError("下载签名已过期，正在重试", status=403)
                    continue
                if resp.status_code == 416:
                    # Server thinks our offset is beyond EOF; restart cleanly.
                    try:
                        part.unlink()
                    except OSError:
                        pass
                    last_error = LinkError("续传位置无效，将重新下载", status=416)
                    continue
                if resp.status_code not in (200, 206):
                    raise LinkError(f"下载失败（HTTP {resp.status_code}）", status=resp.status_code)

                if resp.status_code == 200 and existing:
                    existing = 0
                mode = "ab" if resp.status_code == 206 and existing else "wb"
                written = existing
                with open(part, mode) as fh:
                    for chunk in resp.iter_bytes(CHUNK):
                        if cancel and cancel.is_set():
                            fh.flush()
                            raise LinkCancelled("已取消")
                        if not chunk:
                            continue
                        fh.write(chunk)
                        written += len(chunk)
                        if progress:
                            progress(written, total)
                    fh.flush()
                    os.fsync(fh.fileno())
            got = part.stat().st_size if part.exists() else 0
            if total and got != total:
                last_error = LinkError(f"下载不完整（{got}/{total} 字节）")
                continue
            os.replace(part, dest)
            if progress:
                progress(total or got, total or got)
            return dest
        except LinkCancelled:
            raise
        except LinkError:
            raise
        except httpx.HTTPError as exc:
            last_error = LinkError(f"下载中断：{exc}")
            continue

    raise last_error or LinkError("下载失败")


def download_items(
    session: LinkSession,
    items: list[LinkItem],
    dest_dir: Path,
    *,
    conflict: str = "rename",
    progress: Callable[[str, int, int, int, int], None] | None = None,
    cancel: threading.Event | None = None,
) -> tuple[list[Path], list[str]]:
    """Download selected items; returns (saved paths, errors)."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    total_bytes = sum(max(0, it.size) for it in items)
    done_before = 0
    saved: list[Path] = []
    errors: list[str] = []

    for item in items:
        if cancel and cancel.is_set():
            break
        rel = _safe_rel_path(item.rel_path or item.name)
        target = dest_dir / rel
        final = resolve_conflict(target, conflict)
        if final is None:
            done_before += max(0, item.size)
            continue

        def on_progress(done: int, total: int, _item=item, _base=done_before) -> None:
            if progress:
                progress(_item.rel_path or _item.name, done, total or _item.size,
                         _base + done, total_bytes)

        try:
            saved.append(download_file(session, item, final, progress=on_progress, cancel=cancel))
        except LinkCancelled:
            break
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{item.rel_path or item.name}: {exc}")
        done_before += max(0, item.size)
    return saved, errors


def format_size(n: int) -> str:
    value = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{n} B"


def _cli(argv=None) -> int:
    import argparse
    import sys
    parser = argparse.ArgumentParser(description="Resolve and download an AnyShare share link")
    parser.add_argument("link")
    parser.add_argument("dest", nargs="?", default=".")
    parser.add_argument("--password", default="")
    args = parser.parse_args(argv)
    parsed = parse_link(args.link)
    info = get_link_info(parsed.link_id)
    print(f"title: {info.title}  expires: {info.expires_at}  password_required: {info.password_required}")
    session = obtain_token(parsed.link_id, args.password or None)
    try:
        roots = list_root(session)
        items = list_tree(session, roots, on_progress=lambda p: print("  dir:", p))
        print(f"files: {len(items)}")
        for it in items[:20]:
            print(f"  {it.rel_path}  {format_size(it.size)}")
        if args.dest == "-":
            return 0
        saved, errors = download_items(session, items, Path(args.dest))
        print(f"saved: {len(saved)}  errors: {len(errors)}")
        for e in errors:
            print("  ERR", e, file=sys.stderr)
        return 1 if errors else 0
    finally:
        session.close()


if __name__ == "__main__":
    raise SystemExit(_cli())
