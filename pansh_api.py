"""Minimal AnyShare (Tongji) API client used by PanshFS.

Authentication is handled in-process by pansh_auth; no Pansh CLI is spawned.
"""
import json
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

import httpx

import pansh_auth
from pansh_auth import AuthRequiredError

BASE = "https://yunpan.tongji.edu.cn"

# The server rejects a single osbeginupload above 5 GiB; use multipart beyond.
SINGLE_LIMIT = 5 * 1024**3
PART_SIZE = 200 * 1024 * 1024


class ApiError(Exception):
    pass


def _name_collision(response: httpx.Response) -> bool:
    if response.status_code != 403:
        return False
    try:
        return str(response.json().get("code")) == "403002039"
    except (ValueError, AttributeError):
        return False


class _FileSlice:
    """File-like reader for streaming a byte range without loading it into memory."""

    def __init__(self, path: str, offset: int, length: int):
        self._fh = open(path, "rb")
        self._fh.seek(offset)
        self._left = length

    def read(self, n: int = -1) -> bytes:
        if self._left <= 0:
            return b""
        if n is None or n < 0 or n > self._left:
            n = self._left
        data = self._fh.read(n)
        self._left -= len(data)
        return data

    def __iter__(self):
        while True:
            chunk = self.read(1 << 20)
            if not chunk:
                break
            yield chunk

    def close(self) -> None:
        try:
            self._fh.close()
        except OSError:
            pass

    def __enter__(self) -> "_FileSlice":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class PanshAPI:
    def __init__(self, logger=None):
        self.log = logger or (lambda *args, **kwargs: None)
        self._http = httpx.Client(timeout=60)
        self._lock = threading.RLock()
        try:
            self._token = pansh_auth.token()
            self._home = self._fetch_home()
        except Exception:
            self._http.close()
            raise

    @property
    def home(self) -> str:
        return self._home

    @property
    def token(self) -> str:
        return self._token

    def close(self) -> None:
        self._http.close()

    # ---------- auth ----------

    def _refresh_auth(self) -> None:
        with self._lock:
            record = pansh_auth.refresh()
            self._token = record.cached_token.token

    def _fetch_home(self) -> str:
        try:
            resp = self.request(
                "GET",
                "/api/efast/v1/entry-doc-lib",
                params={"type": "user_doc_lib", "sort": "doc_lib_name", "direction": "asc"},
                timeout=20,
            )
            if resp.status_code == 200:
                data = resp.json()
                items = data if isinstance(data, list) else (
                    data.get("doclibs") or data.get("entries") or [])
                for item in items:
                    name = item.get("name") or item.get("doc_lib_name")
                    if name:
                        return name.strip("/")
        except AuthRequiredError:
            raise
        except Exception:
            pass
        resp = self.request("POST", "/api/eacp/v1/user/get", json={}, timeout=20)
        if resp.status_code == 200:
            data = resp.json() or {}
            name = data.get("name") or data.get("username")
            if name:
                return name.strip("/")
        raise ApiError("无法获取云盘 home")

    # ---------- raw http ----------

    def _post_raw(self, path: str, body: dict) -> httpx.Response:
        for attempt in range(2):
            resp = self._http.post(
                BASE + "/api/efast/v1" + path,
                json=body,
                headers={"Authorization": f"Bearer {self._token}"},
                timeout=180,
            )
            if resp.status_code == 401 and attempt == 0:
                self._refresh_auth()
                continue
            return resp
        raise AuthRequiredError("AnyShare 登录已失效，请重新登录")

    def api(self, path: str, body: dict) -> dict:
        resp = self._post_raw(path, body)
        if resp.status_code in (403, 404):
            raise FileNotFoundError(path)
        if resp.status_code >= 400:
            raise ApiError(f"{path}: HTTP {resp.status_code} {resp.text[:300]}")
        return resp.json() if resp.text else {}

    def request(
        self,
        method: str,
        path: str,
        *,
        json: dict | None = None,
        params: dict | list | None = None,
        timeout: float = 60,
    ) -> httpx.Response:
        url = path if path.startswith("http") else BASE + path
        last = None
        for attempt in range(2):
            last = self._http.request(
                method,
                url,
                json=json,
                params=params,
                headers={"Authorization": f"Bearer {self._token}"},
                timeout=timeout,
            )
            if last.status_code == 401 and attempt == 0:
                self._refresh_auth()
                continue
            return last
        return last

    # ---------- quota ----------

    def quota(self) -> dict:
        """Return the current user's quota: {"allocated": int, "used": int}."""
        resp = self.request("GET", "/api/efast/v1/quota/user", timeout=20)
        if resp.status_code == 200:
            try:
                data = resp.json() or {}
                return {
                    "allocated": int(data.get("allocated") or 0),
                    "used": int(data.get("used") or 0),
                }
            except Exception:
                return {}
        return {}

    # ---------- metadata ----------

    def resolve(self, namepath: str) -> dict:
        return self.api("/file/getinfobypath", {"namepath": namepath})

    def list_dir(self, docid: str) -> dict:
        return self.api("/dir/list", {"docid": docid, "attr": False})

    def download_url(self, docid: str) -> str:
        data = self.api("/file/osdownload", {"docid": docid, "authtype": "QUERY_STRING"})
        return data["authrequest"][1]

    # ---------- mutations ----------

    def create_dir(self, parent_docid: str, name: str) -> str:
        return self.api("/dir/create", {"docid": parent_docid, "name": name})["docid"]

    def delete_file(self, docid: str) -> None:
        self.api("/file/delete", {"docid": docid})

    def delete_dir(self, docid: str) -> None:
        self.api("/dir/delete", {"docid": docid})

    def rename(self, docid: str, name: str, *, is_dir: bool = False) -> None:
        for path in (("/dir/rename" if is_dir else "/file/rename"), "/file/rename"):
            response = self._post_raw(path, {"docid": docid, "name": name, "ondup": 1})
            if _name_collision(response):
                raise FileExistsError(f"云端已存在同名文件：{name}")
            if response.status_code == 404:
                continue
            if response.status_code >= 400:
                raise ApiError(f"无法更改云端文件名：HTTP {response.status_code}")
            return
        raise FileNotFoundError(docid)

    def move(self, docid: str, dest_parent: str, *, is_dir: bool = False) -> str:
        for path in (("/dir/move" if is_dir else "/file/move"), "/file/move"):
            try:
                moved = self.api(path, {"docid": docid, "destparent": dest_parent, "ondup": 1})
                return moved.get("docid") or docid
            except FileNotFoundError:
                continue
        raise ApiError("move failed")

    # ---------- upload ----------

    def upload(
        self,
        local_path: str,
        parent_docid: str | None,
        name: str | None,
        *,
        existing_docid: str | None = None,
        rev: str | None = None,
    ) -> tuple[str, str]:
        size = os.path.getsize(local_path)
        if size > SINGLE_LIMIT:
            return self._multipart_upload(local_path, parent_docid, name, existing_docid, rev, size)
        return self._single_upload(local_path, parent_docid, name, existing_docid, rev, size)

    @staticmethod
    def _headers(entry: list[str]) -> dict[str, str]:
        headers = {}
        for raw in entry[2:]:
            key, _, value = raw.partition(": ")
            if key and value and key.lower() != "x-as-userid":
                headers[key] = value
        return headers

    def _begin_upload(self, path, body):
        response = self._post_raw(path, body)
        if _name_collision(response):
            raise FileExistsError(f"云端已存在同名文件：{body.get('name', '')}")
        if response.status_code in (403, 404):
            raise FileNotFoundError(path)
        if response.status_code >= 400:
            raise ApiError(f"上传初始化失败：HTTP {response.status_code}")
        return response.json()

    def _single_upload(self, local_path, parent_docid, name, existing_docid, rev, size):
        body = {"docid": existing_docid or parent_docid, "length": size, "reqmethod": "PUT"}
        if existing_docid:
            if rev:
                body["editedrev"] = rev
        else:
            body.update(name=name, ondup=1)
        info = self._begin_upload("/file/osbeginupload", body)
        method, url, *raw = info["authrequest"]
        headers = self._headers(info["authrequest"])
        headers["Content-Length"] = str(size)
        with open(local_path, "rb") as fh:
            resp = self._http.request(method, url, headers=headers, content=fh, timeout=None)
        resp.raise_for_status()
        self.api("/file/osendupload", {"docid": info["docid"], "rev": info["rev"]})
        return info["docid"], info["rev"]

    def _multipart_upload(self, local_path, parent_docid, name, existing_docid, rev, size):
        init = {"docid": existing_docid or parent_docid, "length": size}
        if existing_docid:
            if rev:
                init["editedrev"] = rev
        else:
            init["name"] = name
            init["ondup"] = 1
        info = self._begin_upload("/file/osinitmultiupload", init)
        docid, new_rev, uploadid = info["docid"], info["rev"], info["uploadid"]

        count = (size + PART_SIZE - 1) // PART_SIZE
        authrequests = self.api(
            "/file/osuploadpart",
            {"docid": docid, "rev": new_rev, "uploadid": uploadid, "parts": f"1-{count}"},
        )["authrequests"]

        def put(index: int):
            entry = authrequests[str(index)]
            method, url, *raw = entry
            headers = self._headers(entry)
            offset = (index - 1) * PART_SIZE
            length = min(PART_SIZE, size - offset)
            headers["Content-Length"] = str(length)
            with _FileSlice(local_path, offset, length) as reader:
                resp = self._http.request(method, url, headers=headers, content=reader, timeout=None)
            resp.raise_for_status()
            return index, resp.headers.get("etag", ""), length

        partinfo: dict[str, list] = {}
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(put, index) for index in range(1, count + 1)]
            for future in as_completed(futures):
                index, etag, length = future.result()
                partinfo[str(index)] = [etag, length]

        resp = self._post_raw(
            "/file/oscompleteupload",
            {"partinfo": partinfo, "docid": docid, "rev": new_rev, "uploadid": uploadid},
        )
        if resp.status_code >= 400:
            raise ApiError(f"complete upload: HTTP {resp.status_code} {resp.text[:300]}")
        self._finalize_multipart(resp.text)
        self.api("/file/osendupload", {"docid": docid, "rev": new_rev})
        return docid, new_rev

    def _finalize_multipart(self, text: str) -> None:
        match = re.search(r"--([^\r\n]+)\s*\n(.*?)\n--\1\s*\n(.*?)\n--\1--", text, re.S)
        if not match:
            return
        first, second = match.group(2), match.group(3)
        start = first.find("<CompleteMultipartUpload")
        end = first.find("</CompleteMultipartUpload>")
        if start < 0 or end < 0:
            return
        xml = first[start:end + len("</CompleteMultipartUpload>")]
        payload = json.loads(second[second.find("{"):second.rfind("}") + 1])
        entry = payload["authrequest"]
        method, url, *raw = entry
        headers = self._headers(entry)
        resp = self._http.request(method, url, headers=headers, content=xml.encode(), timeout=180)
        resp.raise_for_status()
