import datetime as dt
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

import pansh_share as ps
from pansh_keys import KeyStore, random_key_text
from pansh_names import available_name, encrypted_name, file_view_names
from pansh_ui.share_contacts import ShareContacts


class Cloud:
    def __init__(self, acl=()):
        self.acl = list(acl)
        self.body = None

    def request(self, method, path, *, json=None, **kwargs):
        if path.endswith("perm2/get"):
            return httpx.Response(200, json={"perminfos": self.acl, "inherit": False})
        if path.endswith("perm2/set"):
            self.body = json
            return httpx.Response(200, json={"result": 0})
        if path.endswith("anonymous"):
            self.body = json
            return httpx.Response(201, json={"id": "link"})
        raise AssertionError(path)


class ShareTests(unittest.TestCase):
    def test_contacts_reopen_by_account_without_saving_per_file_grants(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            r = ps.Recipient("user-a", "user", "A", "0001")
            first = ShareContacts("account-a", root)
            first.add([r])
            self.assertEqual(ShareContacts("account-a", root).load(), [r])
            self.assertEqual(ShareContacts("account-b", root).load(), [])
            first.remove(r)
            self.assertEqual(ShareContacts("account-a", root).load(), [])

    def test_realname_acl_keeps_other_direct_permissions_and_separates_recipients(self):
        other = {"accessortype": "user", "accessorid": "unchanged", "endtime": -1,
                 "allow": ["display", "preview"], "deny": [], "read_policy": {"download": False}}
        inherited = dict(other, accessorid="inherited", inheritdocid="folder")
        cloud = Cloud([other, inherited])
        alice = ps.Recipient("a", "user")
        bob = ps.Recipient("b", "department")
        target = ps.Target("doc", "encrypted.docx", False, "Home/encrypted.docx")
        changes = (ps.RecipientGrant(alice, ("display", "preview")), ps.RecipientGrant(bob, ("display", "download")))
        with patch.object(ps, "_get_or_create_realname_link", return_value="named"):
            link = ps.create_realname(target=target, api=cloud, grants=changes, permanent=True, verify=False)
        self.assertTrue(link.active)
        self.assertFalse(cloud.body["inherit"])
        actual = {entry["accessorid"]: entry for entry in cloud.body["perminfos"]}
        self.assertEqual(actual["unchanged"], other)
        self.assertNotIn("inherited", actual)
        self.assertEqual(actual["a"]["allow"], ["display", "preview"])
        self.assertEqual(actual["b"]["allow"], ["display", "download"])

    def test_folder_upload_and_extraction_code(self):
        cloud = Cloud()
        target = ps.Target("doc", "upload folder", True, "Home/upload")
        ps.create_anonymous(api=cloud, target=target, upload=True, password="0042", preview=False, download=False, verify=False)
        self.assertEqual(cloud.body["password"], "0042")
        self.assertEqual(set(cloud.body["item"]["allow"]), {"create", "display"})
        for invalid in ("12", "12ab", "１２３４", "1234 "):
            with self.assertRaises(ps.ShareError):
                ps.validate_extraction_code(invalid)
        with self.assertRaisesRegex(ps.ShareError, "文件夹"):
            ps.create_anonymous(api=cloud, target=ps.Target("file", "file", False, "Home/file"), upload=True)
        expires = ps.expires_at(when=dt.datetime(2035, 1, 2, tzinfo=dt.timezone.utc))
        self.assertEqual(expires, "2035-01-02T00:00:00Z")

    def test_import_multiple_actual_encryption_keys_from_one_message(self):
        with tempfile.TemporaryDirectory() as directory:
            store = KeyStore(Path(directory))
            try:
                first, second = random_key_text(), random_key_text()
                payload = f"https://example.test/link/test\r\n提取码：0042\r\n加密密钥：{first}\r\n加密密钥：{second}"
                keys = store.add_all("测试", payload)
                self.assertEqual([key.export_text() for key in keys], [first, second])
            finally:
                store.close()

    def test_locked_aliases_avoid_real_names_and_fit_windows(self):
        files = [{"name": "report.docx", "docid": "a"}, {"name": "report.docx.psfenc", "docid": "b"},
                 {"name": "名" * 248 + ".txt", "docid": "c"}]
        aliases = file_view_names(files, ())
        self.assertEqual(aliases["a"], ("report.docx", "report.docx"))
        self.assertEqual(aliases["b"], ("report.docx.psfenc", "report (1).docx"))
        for locked, unlocked in aliases.values():
            self.assertLessEqual(len(locked.encode("utf-16-le")), 510)
            self.assertLessEqual(len(unlocked.encode("utf-16-le")), 510)
        self.assertEqual(aliases["b"][0], files[1]["name"])
        self.assertEqual(encrypted_name("real.psfenc"), "real.psfenc.psfenc")
        self.assertEqual(available_name("Report.docx", {"report.docx", "report (1).docx"}), "Report (2).docx")
        long_name = "文" * 250 + ".docx"
        next_name = available_name(long_name, {long_name.casefold()})
        self.assertEqual(len(next_name.encode("utf-16-le")), 510)
        self.assertTrue(next_name.endswith(" (1).docx"))


if __name__ == "__main__":
    unittest.main()
