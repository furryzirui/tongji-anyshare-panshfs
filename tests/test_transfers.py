import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

import pansh_crypt as crypto
import pansh_file_operations as operations
import pansh_paths as paths
import pansh_share_crypt as sharing
import panshfs as fs
from pansh_keys import KeyStore
from pansh_manifests import FolderShares, is_manifest

HTTP_CLIENT = httpx.Client


class MemoryCloud:
    home = "Home"

    def __init__(self):
        self.objects = {}
        self.write_count = 0
        self.add(self.home, None)

    def add(self, remote, content):
        rev = self.objects.get(remote, (0, b""))[0] + 1
        self.objects[remote] = rev, content
        return self.resolve(remote)

    def resolve(self, remote):
        try:
            rev, content = self.objects[remote]
        except KeyError as exc:
            raise FileNotFoundError(remote) from exc
        return {"docid": remote, "name": remote.rsplit("/", 1)[-1], "rev": str(rev),
                "modified": rev, "size": -1 if content is None else len(content)}

    def list_dir(self, docid):
        dirs, files = [], []
        for remote, (_, content) in self.objects.items():
            if remote.rpartition("/")[0] == docid:
                (dirs if content is None else files).append(self.resolve(remote))
        return {"dirs": dirs, "files": files}

    def download_url(self, docid):
        return f"https://example.test/{docid}"

    def quota(self):
        return {"allocated": 10 * 1024**3, "used": 1024**2}

    def upload(self, source, parent, name, *, existing_docid=None, rev=None):
        docid = existing_docid or f"{parent}/{name}"
        if existing_docid and self.resolve(docid)["rev"] != rev:
            raise RuntimeError("file version changed")
        self.write_count += 1
        info = self.add(docid, Path(source).read_bytes())
        return docid, info["rev"]

    def transfer(self, old, new):
        for name, (_, content) in list(self.objects.items()):
            if name == old or name.startswith(old + "/"):
                self.add(new + name[len(old):], content)

    def handle(self, request):
        blob = self.objects[request.url.path.lstrip("/")][1]
        if "Range" not in request.headers:
            return httpx.Response(200, content=blob)
        start, end = map(int, request.headers["Range"].removeprefix("bytes=").split("-"))
        return httpx.Response(206, content=blob[start:end + 1])

    def close(self):
        pass


class TransferTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.sender = self.root / "sender"
        self.receiver = self.root / "receiver"
        self.api = MemoryCloud()
        self.keys = KeyStore(self.sender)
        self.addCleanup(self.keys.close)
        self.key = self.keys.generate("Shared files")
        self.plain = b"sample content\x00" * 400
        self.path = paths.MOUNT + "\\sample.txt"
        self.remote = "Home/sample.txt"
        self.api.add(self.remote, self.encrypted(self.plain))
        self.enterContext(patch.object(paths, "TMP_DIR", self.root))
        self.enterContext(patch.object(paths, "ensure_dirs"))
        self.enterContext(patch.object(paths, "refresh_explorer"))

    def encrypted(self, plain):
        src, dst = self.root / "src", self.root / "encrypted"
        src.write_bytes(plain)
        crypto.encrypt_file(src, dst, self.key.secret)
        return dst.read_bytes()

    def client(self):
        return HTTP_CLIENT(transport=httpx.MockTransport(self.api.handle))

    def test_single_file_transfers_and_shares_keep_ciphertext(self):
        expected = operations.resolve_item(self.api, self.path)
        with self.client() as client:
            shares = FolderShares(self.api, client)
            password = sharing._share_file(self.api, client, expected, self.keys.snapshot(), shares)
            expected = operations.resolve_item(self.api, self.path)
            self.assertEqual(password, sharing._share_file(self.api, client, expected, self.keys.snapshot(), shares))
            self.assertEqual(self.api.write_count, 1)
            self.api.transfer(self.remote, "Home/Transferred.txt")
            transferred = operations.resolve_item(self.api, paths.MOUNT + "\\Transferred.txt")
            receiver = KeyStore(self.receiver)
            self.addCleanup(receiver.close)
            raw = self.api.objects[transferred.docid][1]
            state = operations.inspect_file(self.api, client, transferred, receiver.snapshot(), shares)
            self.assertTrue(state.ciphertext)
            self.assertIsNone(state.match)
            receiver.import_share("From sender", password)
            match = operations.inspect_file(self.api, client, transferred, receiver.snapshot(), shares).match
            self.assertEqual(match.header.plaintext_size, len(self.plain))
            self.assertEqual(self.api.objects[transferred.docid][1], raw)

    def test_folder_transfer_uses_manifest_in_ancestor(self):
        for folder in ("Home/Send", "Home/Send/Sub"):
            self.api.add(folder, None)
        self.api.add("Home/Send/Sub/encrypted.txt", self.api.objects[self.remote][1])
        self.api.add("Home/Send/plain.txt", self.plain)
        origin = operations.resolve_item(self.api, paths.MOUNT + "\\Send")
        with self.client() as client:
            shares = FolderShares(self.api, client)
            first = sharing._share_folder(self.api, client, origin, self.keys.snapshot(), shares, "passphrase-first")
            sharing._share_folder(self.api, client, origin, self.keys.snapshot(), shares, "passphrase-second")
            self.assertTrue(any(is_manifest(item["name"]) for item in self.api.list_dir(origin.docid)["files"]))
            self.api.transfer("Home/Send", "Home/Transferred")
            receiver = KeyStore(self.receiver)
            self.addCleanup(receiver.close)
            receiver.import_share("First link", first)
            path = paths.MOUNT + "\\Transferred\\Sub\\encrypted.txt"
            item = operations.resolve_item(self.api, path)
            view = operations.inspect_file(self.api, client, item, receiver.snapshot(), shares)
            self.assertTrue(view.ciphertext)
            self.assertIsNotNone(view.match)
            source, output = self.root / "downloaded", self.root / "plaintext"
            operations.download_file(self.api, client, item, source)
            crypto.decrypt_file_using_header(source, output, view.match.header)
            self.assertEqual(output.read_bytes(), self.plain)
            self.assertEqual(self.api.objects["Home/Transferred/plain.txt"][1], self.plain)

    def test_right_click_rekeys_and_only_manual_decrypt_uploads_plaintext(self):
        second = self.keys.generate("Replacement")
        expected = operations.resolve_item(self.api, self.path)
        with (patch.object(operations, "PanshAPI", return_value=self.api),
              patch.object(operations, "KeyStore", side_effect=lambda: KeyStore(self.sender)),
              patch.object(operations.httpx, "Client", side_effect=lambda **_: self.client())):
            operations.transform_file(self.path, expected, key_id=second.id)
        payload = self.api.objects[expected.docid][1]
        self.assertEqual(crypto.parse_header(payload, second.secret).plaintext_size, len(self.plain))
        with self.assertRaises(crypto.WrongPassword):
            crypto.parse_header(payload, self.key.secret)
        latest = operations.resolve_item(self.api, self.path)
        with (patch.object(operations, "PanshAPI", return_value=self.api),
              patch.object(operations, "KeyStore", side_effect=lambda: KeyStore(self.sender)),
              patch.object(operations.httpx, "Client", side_effect=lambda **_: self.client())):
            with self.assertRaisesRegex(crypto.CryptError, "修改"):
                operations.transform_file(self.path, expected, key_id=None)
            operations.transform_file(self.path, latest, key_id=None)
        self.assertEqual(self.api.objects[expected.docid][1], self.plain)

    def test_real_winfsp_mount_badges_and_keeps_names(self):
        import ctypes
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        mount = next(f"{chr(65 + i)}:" for i in range(25, 4, -1) if not (mask & (1 << i)))
        point = Path(mount + "\\")
        self.enterContext(patch.multiple(fs, PanshAPI=lambda **_: self.api, DATA_DIR=self.sender,
                                         CACHE=self.root / "cache", TMP=self.root / "tmp"))
        ops = fs.PanshFS()
        self.addCleanup(ops.keys.close)
        ops._downloads.close()
        ops._downloads = self.client()
        ops._shares = FolderShares(self.api, ops._downloads)
        self.addCleanup(ops._downloads.close)
        drive = fs.FileSystem(mount, ops, read_only_volume=0, sector_size=512,
                              sectors_per_allocation_unit=1, volume_creation_time=fs.filetime_now(),
                              volume_serial_number=0, file_info_timeout=1000, case_sensitive_search=1,
                              case_preserved_names=1, unicode_on_disk=1, persistent_acls=1,
                              um_file_context_is_user_context2=1, file_system_name="PanshFS Test",
                              reject_irp_prior_to_transact0=0)
        drive.start()
        self.addCleanup(drive.stop)
        self.keys.select_upload_key(self.key.id)
        self.keys.toggle_upload()
        plain = point / "copied.txt"
        plain.write_bytes(self.plain)
        payload = self.api.objects["Home/copied.txt"][1]
        self.assertEqual(plain.read_bytes(), self.plain)
        self.assertTrue(plain.stat().st_file_attributes & fs.CIPHER_ATTRIBUTE)
        with plain.open("wb") as out:
            out.write(self.plain[::-1])
            out.flush()
            os.fsync(out.fileno())
            out.seek(0)
            out.write(b"prefix")
        final = b"prefix" + self.plain[::-1][6:]
        self.assertEqual(plain.read_bytes(), final)
        (point / "preserved.txt").write_bytes(payload)
        self.assertEqual(self.api.objects["Home/preserved.txt"][1], payload)
        blank = point / "blank.txt"
        blank.touch()
        self.assertTrue(blank.stat().st_file_attributes & fs.CIPHER_ATTRIBUTE)
        self.assertEqual(blank.stat().st_size, 0)
        self.keys.remove(self.key.id)
        ops._invalidate()
        unknown = ops._resolve("\\preserved.txt")
        self.assertTrue(unknown.attributes() & fs.CIPHER_ATTRIBUTE)
        self.assertIsNone(unknown.cipher_match)
        self.assertEqual(ops.read(ops.open("\\preserved.txt", 0, 0), 0, len(payload)), payload)


if __name__ == "__main__":
    unittest.main()
