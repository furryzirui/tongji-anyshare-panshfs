#!/usr/bin/env python3
"""AnyShare share-link API layer + CLI.

Supports anonymous links ("共享给任意用户") and realname grants
("共享给指定用户") via the Tongji AnyShare web API.
"""
import argparse
import datetime as dt
import json
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Sequence
from urllib.parse import quote

import httpx

from pansh_api import BASE, PanshAPI
from pansh_paths import MOUNT

PERMANENT_EXPIRES = "1970-01-01T00:00:00Z"
PERM_BITS = {
    "display": 1,
    "preview": 2,
    "download": 4,
    "create": 8,
    "modify": 16,
    "delete": 32,
    "cache": 64,
}
EXTRACTION_CODE = re.compile(r"[0-9]{4,}\Z")


class ShareError(RuntimeError):
    def __init__(self, message, *, code=None, status=None):
        super().__init__(message)
        self.code = code
        self.status = status


@dataclass(frozen=True)
class Target:
    docid: str
    name: str
    is_dir: bool
    remote: str


@dataclass
class ShareLink:
    kind: str
    link_id: str | None
    url: str | None
    expires_at: str | None = None
    active: bool = False
    pending_approval: bool = False
    message: str = ""
    target: Target | None = None
    raw: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Recipient:
    accessorid: str
    accessortype: str
    name: str = ""
    account: str = ""
    deppath: str = ""

    @property
    def identity(self) -> tuple[str, str]:
        return self.accessortype, self.accessorid


@dataclass(frozen=True)
class RecipientGrant:
    recipient: Recipient
    permissions: tuple[str, ...]


@dataclass(frozen=True)
class SharePolicy:
    default_days: int | None = 7
    max_days: int | None = None
    allow_mask: int = 0
    default_mask: int = 0
    must_set_password: bool = False
    default_times: int = -1
    max_times: int = -1


@dataclass(frozen=True)
class ShareCapabilities:
    out_link: bool = True
    inner_link: bool = True


def link_url(link_id: str) -> str:
    return f"{BASE}/link/{link_id}"


def _api_and_remote(path: str, api: PanshAPI | None = None) -> tuple[PanshAPI, str]:
    api = api or PanshAPI()
    home = api.home
    raw = (path or "").strip().strip('"')
    if len(raw) >= 2 and raw[1] == ":":
        if raw[0].upper() != MOUNT[0].upper():
            raise ShareError(f"仅支持 {MOUNT} 盘路径或云端路径")
        rest = raw[2:].replace("\\", "/").strip("/")
        remote = home if not rest else f"{home}/{rest}"
    else:
        raw = raw.replace("\\", "/").strip("/")
        if raw == home or raw.startswith(home + "/"):
            remote = raw
        else:
            remote = home if not raw else f"{home}/{raw}"
    return api, remote


def resolve_target(path: str, *, api: PanshAPI | None = None) -> Target:
    api, remote = _api_and_remote(path, api)
    try:
        raw = path.strip().strip('"')
        if len(raw) >= 2 and raw[1] == ":":
            from pansh_file_operations import resolve_item

            item = resolve_item(api, raw)
            return Target(item.docid, item.name, item.is_dir, item.remote)
        info = api.resolve(remote)
    except FileNotFoundError as exc:
        raise ShareError("路径不存在或无权限") from exc
    size = info.get("size", 0)
    is_dir = size == -1 or info.get("type") in ("folder", "dir")
    name = info.get("name") or remote.rsplit("/", 1)[-1]
    return Target(info["docid"], name, is_dir, remote)


def expires_at(*, days: int | None = 7, permanent: bool = False,
               when: dt.datetime | None = None) -> str:
    if permanent or days is None:
        return PERMANENT_EXPIRES
    moment = when or (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days))
    if moment.tzinfo is None:
        moment = moment.astimezone()
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def expires_at_us(*, days: int | None = 7, permanent: bool = False,
                  when: dt.datetime | None = None) -> int:
    """AnyShare permission endtime is microseconds since epoch; -1 = never."""
    if permanent or days is None:
        return -1
    moment = when or (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days))
    if moment.tzinfo is None:
        moment = moment.astimezone()
    return int(moment.timestamp() * 1_000_000)


def anonymous_allow(*, preview=True, download=True, upload=False) -> list[str]:
    names = []
    if upload:
        names.append("create")
    if download:
        names.append("download")
    if preview:
        names.append("preview")
    if names:
        names.append("display")
    return names


def realname_allow(*, preview=True, download=True, upload=False,
                   modify=False, delete=False) -> list[str]:
    names = ["display"]
    if preview:
        names.append("preview")
    if download:
        names.append("download")
    if upload:
        names.append("create")
    if modify:
        names.append("modify")
    if delete:
        names.append("delete")
    return list(dict.fromkeys(names))


def _mask(value) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, (list, tuple, set)):
        return sum(PERM_BITS.get(item, 0) for item in set(map(str, value)))
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return _mask([part.strip() for part in value.split(",")])
    return 0


def accepts_permissions(policy: SharePolicy, permissions) -> bool:
    return _mask(permissions) & ~policy.allow_mask == 0


def validate_extraction_code(code: str) -> None:
    if code and not EXTRACTION_CODE.fullmatch(code):
        raise ShareError("提取码至少需要 4 位数字（0–9）")


def normalize_policy(raw: dict | None, *, kind: str) -> SharePolicy:
    raw = raw or {}
    validity = raw.get("validity_period") or {}
    perm = raw.get("perm") or {}
    default = validity.get("default")
    maximum = validity.get("maximum")
    default_days = 7 if default is None else (None if int(default) <= 0 else int(default))
    max_days = None if maximum in (-1, None) else int(maximum)
    times = raw.get("access_times") or {}
    return SharePolicy(
        default_days=default_days,
        max_days=max_days,
        allow_mask=_mask(perm.get("allow")),
        default_mask=_mask(perm.get("default")),
        must_set_password=bool(raw.get("must_set_password", False)),
        default_times=int(times.get("default", -1)),
        max_times=int(times.get("maximum", -1)),
    )


def get_anonymous_config(api: PanshAPI) -> dict:
    try:
        resp = api.request("GET", "/api/doc-share/v1/sharing-configuration-scope/anyone", timeout=20)
        if resp.status_code == 200:
            return resp.json() or {}
    except Exception:
        pass
    return {
        "validity_period": {"default": 7, "maximum": -1},
        "perm": {"allow": ["display", "preview", "download"],
                 "default": ["display", "preview", "download"]},
        "access_times": {"default": -1, "maximum": -1},
        "must_set_password": False,
    }


def get_realname_config(api: PanshAPI) -> dict:
    try:
        resp = api.request("GET", "/api/doc-share/v1/sharing-configuration-scope/user", timeout=20)
        if resp.status_code == 200:
            return resp.json() or {}
    except Exception:
        pass
    return {
        "validity_period": {"default": 7, "maximum": -1},
        "perm": {"allow": 63, "default": 7},
    }


def get_share_capabilities(api: PanshAPI) -> ShareCapabilities:
    try:
        resp = api.request("POST", "/api/eacp/v1/perm1/getsharedocconfig", json={}, timeout=20)
        if resp.status_code == 200:
            data = resp.json() or {}
            return ShareCapabilities(
                out_link=bool(data.get("enable_user_doc_out_link_share", True)),
                inner_link=bool(data.get("enable_user_doc_inner_link_share", True)),
            )
    except Exception:
        pass
    return ShareCapabilities()


def current_user(api: PanshAPI) -> dict:
    try:
        resp = api.request("POST", "/api/eacp/v1/user/get", json={}, timeout=20)
        if resp.status_code == 200:
            return resp.json() or {}
    except Exception:
        pass
    return {}


def list_links(api: PanshAPI, target: Target, kind: str = "anonymous") -> list[dict]:
    item_type = "folder" if target.is_dir else "file"
    item_id = quote(target.docid, safe="")
    resp = api.request(
        "GET",
        f"/api/shared-link/v1/document/{item_type}/{item_id}",
        params={"type": kind},
        timeout=30,
    )
    if resp.status_code != 200:
        return []
    data = resp.json()
    return data if isinstance(data, list) else []


def get_link(api: PanshAPI, link_id: str) -> dict | None:
    resp = api.request("GET", f"/api/shared-link/v1/links/{link_id}", timeout=20)
    if resp.status_code == 200:
        return resp.json() or {}
    return None


def check_link(api: PanshAPI, link: ShareLink) -> bool:
    if not link.link_id:
        return False
    if link.kind == "anonymous":
        return get_link(api, link.link_id) is not None
    if link.target:
        return any(item.get("id") == link.link_id
                   for item in list_links(api, link.target, "realname"))
    return get_link(api, link.link_id) is not None


def wait_link_active(api: PanshAPI, link: ShareLink, *, timeout=60, interval=2) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if check_link(api, link):
            return True
        time.sleep(interval)
    return False


def _raise_api(resp: httpx.Response, prefix: str) -> None:
    try:
        data = resp.json()
    except Exception:
        data = {}
    cause = data.get("cause") or data.get("message") or (resp.text or "")[:200]
    raise ShareError(f"{prefix}：{cause}", code=data.get("code"), status=resp.status_code)


def create_anonymous(path: str = "", *, preview=True, download=True, upload=False,
                     days: int | None = 7, permanent=False, when: dt.datetime | None = None,
                     password: str = "", title: str | None = None, limited_times: int = -1,
                     verify: bool = True, verify_timeout: float = 60,
                     api: PanshAPI | None = None, target: Target | None = None) -> ShareLink:
    api = api or PanshAPI()
    if target is None:
        target = resolve_target(path, api=api)
    validate_extraction_code(password)
    if upload and not target.is_dir:
        raise ShareError("外部上传需要分享文件夹")
    allow = anonymous_allow(preview=preview, download=download, upload=upload)
    if not allow:
        raise ShareError("至少选择一项权限")
    expires = expires_at(days=days, permanent=permanent, when=when)
    body = {
        "item": {"id": target.docid, "type": "folder" if target.is_dir else "file", "allow": allow},
        "title": title or target.name,
        "expires_at": expires,
        "password": password or "",
        "limited_times": limited_times,
    }
    resp = api.request("POST", "/api/shared-link/v1/document/anonymous", json=body, timeout=30)
    if resp.status_code == 202:
        return ShareLink("anonymous", None, None, expires, False, True,
                         "已提交分享申请，需管理员审批后生效", target=target)
    if resp.status_code >= 400:
        if upload and resp.status_code == 403:
            _raise_api(resp, "AnyShare 没有允许此文件夹的外部上传")
        _raise_api(resp, "创建分享链接失败")
    data = resp.json() or {}
    link_id = data.get("id")
    if not link_id:
        raise ShareError("服务端未返回链接 id", status=resp.status_code)
    link = ShareLink("anonymous", link_id, link_url(link_id), expires, False, False, "", target=target)
    if verify:
        link.active = wait_link_active(api, link, timeout=verify_timeout)
        if not link.active:
            link.message = "链接已创建，但暂未确认生效（可能触发限流/审批），请稍后重试或到网页版查看"
    else:
        link.active = True
    return link


def _get_or_create_realname_link(api: PanshAPI, target: Target) -> str:
    for item in list_links(api, target, "realname"):
        if item.get("id"):
            return item["id"]
    resp = api.request(
        "POST",
        "/api/shared-link/v1/document/realname",
        json={"item": {"id": target.docid, "type": "folder" if target.is_dir else "file"}},
        timeout=30,
    )
    if resp.status_code >= 400:
        _raise_api(resp, "创建实名分享链接失败")
    data = resp.json() or {}
    if data.get("id"):
        return data["id"]
    raise ShareError("服务端未返回实名链接 id", status=resp.status_code)


def apply_recipient_grants(api: PanshAPI, docid: str, grants: Sequence[RecipientGrant], end_us: int) -> None:
    from pansh_paths import cloud_write_lock

    with cloud_write_lock(docid):
        response = api.request("POST", "/api/eacp/v1/perm2/get", json={"docid": docid}, timeout=20)
        if response.status_code != 200:
            _raise_api(response, "读取现有共享权限失败")
        current = response.json() or {}
        if not isinstance(current.get("perminfos"), list):
            raise ShareError("无法确认文件的现有权限")
        changed = {grant.recipient.identity for grant in grants}
        perminfos = []
        previous = {}
        for entry in current["perminfos"]:
            identity = (entry["accessortype"], entry["accessorid"])
            if entry.get("inheritdocid") or entry.get("inheritpath"):
                continue
            if identity in changed:
                previous[identity] = entry
                continue
            # perm2/set replaces the complete direct ACL. Preserve other grants and their expiration.
            perminfos.append({field: entry[field] for field in
                              ("accessorid", "accessortype", "allow", "deny", "endtime", "read_policy") if field in entry})
        for grant in grants:
            before = previous.get(grant.recipient.identity) or {}
            entry = {"accessorid": grant.recipient.accessorid, "accessortype": grant.recipient.accessortype,
                     "allow": list(grant.permissions), "deny": before.get("deny", []), "endtime": end_us}
            if "read_policy" in before:
                entry["read_policy"] = before["read_policy"]
            perminfos.append(entry)
        response = api.request("POST", "/api/eacp/v1/perm2/set",
                               json={"docid": docid, "perminfos": perminfos, "inherit": current.get("inherit", True)},
                               timeout=30)
        if response.status_code >= 400:
            _raise_api(response, "设置实名权限失败")
        result = response.json() or {}
        if result.get("result", 0) != 0:
            raise ShareError("AnyShare 未接受实名权限修改", code=result.get("code"), status=response.status_code)


def create_realname(path: str = "", *, recipients: Sequence[Recipient] = (), grants: Sequence[RecipientGrant] = (),
                    preview=True, download=True, upload=False, modify=False, delete=False,
                    days: int | None = 7, permanent=False, when: dt.datetime | None = None,
                    verify: bool = True, verify_timeout: float = 60,
                    api: PanshAPI | None = None, target: Target | None = None) -> ShareLink:
    api = api or PanshAPI()
    target = target or resolve_target(path, api=api)
    if not grants:
        allow = tuple(realname_allow(preview=preview, download=download, upload=upload, modify=modify, delete=delete))
        grants = tuple(RecipientGrant(person, allow) for person in recipients)
    if not grants:
        raise ShareError("至少选择一个接收者")
    if len({grant.recipient.identity for grant in grants}) != len(grants):
        raise ShareError("接收者重复")
    if any(not set(grant.permissions) - {"display"} for grant in grants):
        raise ShareError("每位接收者至少需要一项权限")
    end_us = expires_at_us(days=days, permanent=permanent, when=when)
    link_id = _get_or_create_realname_link(api, target)
    apply_recipient_grants(api, target.docid, grants, end_us)
    link = ShareLink("realname", link_id, link_url(link_id),
                     expires_at(days=days, permanent=permanent, when=when),
                     True, False, "", target=target)
    if verify:
        link.active = wait_link_active(api, link, timeout=verify_timeout)
        if not link.active:
            link.message = "实名权限已提交，但链接列表暂未确认，请稍后到网页版查看"
    return link


def search_recipients(api: PanshAPI, keyword: str, *, limit: int = 50,
                      exclude_userid: str | None = None) -> list[Recipient]:
    keyword = (keyword or "").strip()
    if not keyword:
        return []
    resp = api.request("POST", "/api/eacp/v1/department/search",
                       json={"key": keyword, "limit": limit, "start": 0}, timeout=20)
    if resp.status_code >= 400:
        _raise_api(resp, "搜索用户/部门失败")
    data = resp.json() or {}
    out: list[Recipient] = []
    seen = set()
    for item in data.get("userinfos", []) or []:
        uid = item.get("userid") or item.get("id")
        if not uid or (exclude_userid and uid == exclude_userid):
            continue
        key = ("user", uid)
        if key in seen:
            continue
        seen.add(key)
        out.append(Recipient(uid, "user",
                             item.get("name") or item.get("username") or uid,
                             account=item.get("account") or item.get("username") or ""))
    for item in data.get("depinfos", []) or []:
        did = item.get("depid") or item.get("id")
        if not did:
            continue
        key = ("department", did)
        if key in seen:
            continue
        seen.add(key)
        out.append(Recipient(did, "department",
                             item.get("name") or item.get("depname") or did,
                             deppath=item.get("deppath") or item.get("path") or ""))
    return out


def department_roots(api: PanshAPI) -> list[dict]:
    resp = api.request("POST", "/api/eacp/v1/department/getroots", json={}, timeout=20)
    if resp.status_code != 200:
        _raise_api(resp, "加载部门失败")
    return (resp.json() or {}).get("depinfos", []) or []


def department_children(api: PanshAPI, depid: str) -> tuple[list[dict], list[dict]]:
    deps: list[dict] = []
    users: list[dict] = []
    resp = api.request("POST", "/api/eacp/v1/department/getsubdeps",
                       json={"depid": depid}, timeout=20)
    if resp.status_code != 200:
        _raise_api(resp, "加载子部门失败")
    deps = (resp.json() or {}).get("depinfos", []) or []
    resp = api.request("POST", "/api/eacp/v1/department/getsubusers",
                       json={"depid": depid}, timeout=20)
    if resp.status_code != 200:
        _raise_api(resp, "加载部门成员失败")
    users = (resp.json() or {}).get("userinfos", []) or []
    return deps, users


def delete(link_id: str, *, api: PanshAPI | None = None) -> int:
    api = api or PanshAPI()
    resp = api.request("DELETE", f"/api/shared-link/v1/document/anonymous/{link_id}", timeout=30)
    if resp.status_code >= 400:
        _raise_api(resp, "删除分享链接失败")
    return resp.status_code


def create(path: str, days: int = 7, password: str = "") -> str:
    link = create_anonymous(path, days=days, password=password, verify=True)
    if link.pending_approval:
        raise ShareError(link.message)
    if not link.active:
        raise ShareError(link.message or "链接未生效")
    print(link.url)
    return link.link_id


def _parse_to(values: list[str]) -> list[Recipient]:
    recipients = []
    for value in values or []:
        kind, _, ident = value.partition(":")
        kind = kind.strip().lower()
        ident = ident.strip()
        if kind not in ("user", "department") or not ident:
            raise ShareError(f"无效的接收者：{value}（格式 user:<id> 或 department:<id>）")
        recipients.append(Recipient(ident, kind))
    return recipients


def _link_dict(link: ShareLink) -> dict:
    return {
        "kind": link.kind,
        "link_id": link.link_id,
        "url": link.url,
        "expires_at": link.expires_at,
        "active": link.active,
        "pending_approval": link.pending_approval,
        "message": link.message,
        "target": None if link.target is None else {
            "docid": link.target.docid,
            "name": link.target.name,
            "is_dir": link.target.is_dir,
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("path", nargs="?", help="P:\\\\ path or cloud path")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--permanent", action="store_true")
    ap.add_argument("--password", default="")
    ap.add_argument("--preview", dest="preview", action="store_true", default=True)
    ap.add_argument("--no-preview", dest="preview", action="store_false")
    ap.add_argument("--download", dest="download", action="store_true", default=True)
    ap.add_argument("--no-download", dest="download", action="store_false")
    ap.add_argument("--upload", action="store_true")
    ap.add_argument("--realname", action="store_true")
    ap.add_argument("--to", action="append", default=[], help="user:<id> or department:<id>")
    ap.add_argument("--delete", metavar="LINK_ID")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if args.delete:
        try:
            print(delete(args.delete))
        except Exception as exc:
            print(f"失败：{exc}", file=sys.stderr)
            sys.exit(1)
        return
    if not args.path:
        ap.error("need a path or --delete LINK_ID")

    try:
        if args.realname:
            link = create_realname(
                args.path,
                recipients=_parse_to(args.to),
                preview=args.preview,
                download=args.download,
                upload=args.upload,
                days=args.days,
                permanent=args.permanent,
            )
        else:
            link = create_anonymous(
                args.path,
                preview=args.preview,
                download=args.download,
                upload=args.upload,
                days=args.days,
                permanent=args.permanent,
                password=args.password,
            )
    except Exception as exc:
        print(f"失败：{exc}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps(_link_dict(link), ensure_ascii=False))
    else:
        if link.pending_approval:
            print(link.message)
        elif link.url:
            print(link.url)
        if link.message and link.url:
            print(link.message, file=sys.stderr)


if __name__ == "__main__":
    main()
