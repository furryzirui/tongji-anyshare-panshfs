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
        self.paths = {}
        self.write_count = 0
        self.add(self.home, None)

    def add(self, remote, content):
        docid = self.paths.setdefault(remote, remote)
        rev = self.objects.get(docid, (0, b""))[0] + 1
        self.objects[docid] = rev, content
        return self.resolve(remote)

    def resolve(self, remote):
        try:
            docid = self.paths[remote]
            rev, content = self.objects[docid]
        except KeyError as exc:
            raise FileNotFoundError(remote) from exc
        return {"docid": docid, "name": remote.rsplit("/", 1)[-1], "rev": str(rev),
                "modified": rev, "size": -1 if content is None else len(content)}

    def list_dir(self, docid):
        dirs, files = [], []
        for remote, ident in self.paths.items():
            _, content = self.objects[ident]
            if remote.rpartition("/")[0] == docid:
                (dirs if content is None else files).append(self.resolve(remote))
        return {"dirs": dirs, "files": files}

    def download_url(self, docid):
        return f"https://example.test/{docid}"

    def delete_file(self, docid):
        del self.objects[docid]
        del self.paths[self._remote(docid)]

    def _remote(self, docid):
        return next(path for path, ident in self.paths.items() if ident == docid)

    def rename(self, docid, name, *, is_dir=False):
        old = self._remote(docid)
        new = old.rpartition("/")[0] + "/" + name
        if new != old and new in self.paths:
            raise FileExistsError(new)
        del self.paths[old]
        self.paths[new] = docid

    def move(self, docid, dest, *, is_dir=False):
        old = self._remote(docid)
        new = self._remote(dest) + "/" + old.rsplit("/", 1)[-1]
        if new in self.paths:
            raise FileExistsError(new)
        self.paths[new] = self.paths.pop(old)
        return docid

    def quota(self):
        return {"allocated": 10 * 1024**3, "used": 1024**2}

    def upload(self, source, parent, name, *, existing_docid=None, rev=None):
        remote = self._remote(existing_docid) if existing_docid else f"{self._remote(parent)}/{name}"
        if existing_docid and self.resolve(remote)["rev"] != rev:
            raise RuntimeError("file version changed")
        if not existing_docid and remote in self.paths:
            raise FileExistsError(remote)
        self.write_count += 1
        info = self.add(remote, Path(source).read_bytes())
        return info["docid"], info["rev"]

    def transfer(self, old, new):
        for name, docid in list(self.paths.items()):
            if name == old or name.startswith(old + "/"):
                _, content = self.objects[docid]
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
        self.path = paths.MOUNT + "\\sample.txt.psfenc"
        self.remote = "Home/sample.txt.psfenc"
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
        chosen = self.keys.generate("Recipient key")
        password = chosen.export_text()
        with self.client() as client:
            shares = FolderShares(self.api, client)
            self.assertEqual(sharing._share_file(self.api, client, expected, self.keys.snapshot(), shares,
                                                self.key.export_text()), self.key.export_text())
            self.assertEqual(self.api.write_count, 0)
            raw = self.api.objects[expected.docid][1]
            header, _ = sharing.shared_file_header(raw[:crypto.HEADER_SIZE], self.key.export_text())
            self.assertEqual(header.plaintext_size, len(self.plain))
            sharing._share_file(self.api, client, expected, self.keys.snapshot(), shares, password)
            expected = operations.resolve_item(self.api, self.path)
            self.assertEqual(password, sharing._share_file(self.api, client, expected, self.keys.snapshot(), shares, password))
            with self.assertRaises(sharing.ExistingShareKey):
                sharing._share_file(self.api, client, expected, self.keys.snapshot(), shares, "other recipient key")
            self.assertEqual(self.api.write_count, 1)
            self.api.transfer(self.remote, "Home/Transferred.txt.psfenc")
            transferred = operations.resolve_item(self.api, paths.MOUNT + "\\Transferred.txt.psfenc")
            receiver = KeyStore(self.receiver)
            self.addCleanup(receiver.close)
            raw = self.api.objects[transferred.docid][1]
            state = operations.inspect_file(self.api, client, transferred, receiver.snapshot(), shares)
            self.assertTrue(state.ciphertext)
            self.assertIsNone(state.match)
            imported = receiver.add("From sender", f"https://example.test/link/42\n加密分享密钥：{password}")
            match = operations.inspect_file(self.api, client, transferred, receiver.snapshot(), shares).match
            self.assertEqual(match.key, imported)
            header, _ = sharing.shared_file_header(raw[:crypto.HEADER_SIZE], password)
            self.assertEqual(header, match.header)
            self.assertEqual(match.header.plaintext_size, len(self.plain))
            self.assertEqual(self.api.objects[transferred.docid][1], raw)

    def test_folder_transfer_uses_manifest_in_ancestor(self):
        for folder in ("Home/Send", "Home/Send/Sub"):
            self.api.add(folder, None)
        self.api.add("Home/Send/Sub/encrypted.txt.psfenc", self.api.objects[self.remote][1])
        self.api.add("Home/Send/plain.txt", self.plain)
        origin = operations.resolve_item(self.api, paths.MOUNT + "\\Send")
        selected = self.keys.generate("Key for the folder recipient")
        with self.client() as client:
            shares = FolderShares(self.api, client)
            first = sharing._share_folder(self.api, client, origin, self.keys.snapshot(), shares, selected.export_text())
            sharing._share_folder(self.api, client, origin, self.keys.snapshot(), shares, "passphrase-second")
            self.assertTrue(any(is_manifest(item["name"]) for item in self.api.list_dir(origin.docid)["files"]))
            self.api.transfer("Home/Send", "Home/Transferred")
            receiver = KeyStore(self.receiver)
            self.addCleanup(receiver.close)
            imported = receiver.add("First link", first)
            path = paths.MOUNT + "\\Transferred\\Sub\\encrypted.txt.psfenc"
            item = operations.resolve_item(self.api, path)
            view = operations.inspect_file(self.api, client, item, receiver.snapshot(), shares)
            self.assertTrue(view.ciphertext)
            self.assertIsNotNone(view.match)
            self.assertEqual(view.match.key, imported)
            self.assertFalse(view.match.owns_header or view.match.master_key)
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
            updated = operations.transform_file(self.path, expected, key_id=second.id)
        self.assertEqual(updated.name, "sample.txt.psfenc")
        self.assertEqual(updated.docid, expected.docid)
        payload = self.api.objects[expected.docid][1]
        self.assertEqual(crypto.parse_header(payload, second.secret).plaintext_size, len(self.plain))
        with self.assertRaises(crypto.WrongPassword):
            crypto.parse_header(payload, self.key.secret)
        with (patch.object(operations, "PanshAPI", return_value=self.api),
              patch.object(operations, "KeyStore", side_effect=lambda: KeyStore(self.sender)),
              patch.object(operations.httpx, "Client", side_effect=lambda **_: self.client())):
            latest = operations.resolve_item(self.api, self.path)
            self.assertEqual(latest.docid, expected.docid)
            with self.assertRaisesRegex(crypto.CryptError, "修改"):
                operations.transform_file(self.path, expected, key_id=None)
            decrypted = operations.transform_file(self.path, latest, key_id=None)
        self.assertEqual(decrypted.name, "sample.txt")
        self.assertEqual(self.api.objects[expected.docid][1], self.plain)

    def test_cloud_decryption_numbers_conflicts(self):
        self.api.add("Home/sample.txt", b"original")
        self.api.add("Home/sample (1).txt", b"older copy")
        old = operations.resolve_item(self.api, self.path)
        with (patch.object(operations, "PanshAPI", return_value=self.api),
              patch.object(operations, "KeyStore", side_effect=lambda: KeyStore(self.sender)),
              patch.object(operations.httpx, "Client", side_effect=lambda **_: self.client())):
            shown = operations.resolve_item(self.api, paths.MOUNT + "\\sample (2).txt")
            self.assertEqual(shown.docid, old.docid)
            changed = operations.transform_file(self.path, old, key_id=None)
        self.assertEqual(changed.name, "sample (2).txt")
        self.assertEqual(old.docid, changed.docid)
        self.assertEqual(self.api.objects[old.docid][1], self.plain)
        self.assertEqual(self.api.objects["Home/sample.txt"][1], b"original")
        self.assertEqual(self.api.objects["Home/sample (1).txt"][1], b"older copy")

    def test_local_encryption_and_decryption_use_the_same_flow_without_cloud(self):
        original = self.root / "local.txt"
        original.write_bytes(self.plain)
        second = self.keys.generate("Replacement")
        with (patch.object(operations, "PanshAPI", side_effect=AssertionError("local work used AnyShare")),
              patch.object(operations, "KeyStore", side_effect=lambda: KeyStore(self.sender))):
            locked = operations.change_local_encryption(original, key_id=self.key.id)
            self.assertEqual(locked.name, "local.txt.psfenc")
            self.assertFalse(original.exists())
            self.assertEqual(operations.change_local_encryption(locked, key_id=second.id), locked)
            original.write_bytes(b"original file that must not be overwritten")
            plain = operations.change_local_encryption(locked, key_id=None)
            self.assertEqual(plain.name, "local (1).txt")
            self.assertFalse(locked.exists())
            self.assertEqual(plain.read_bytes(), self.plain)
            self.assertEqual(original.read_bytes(), b"original file that must not be overwritten")

    def test_damaged_local_ciphertext_leaves_original_file_in_place(self):
        locked = self.root / "broken.txt.psfenc"
        data = self.encrypted(self.plain)
        damaged = data[:-1] + bytes([data[-1] ^ 1])
        locked.write_bytes(damaged)
        with patch.object(operations, "KeyStore", side_effect=lambda: KeyStore(self.sender)):
            with self.assertRaises(crypto.CryptError):
                operations.change_local_encryption(locked, key_id=None)
        self.assertEqual(locked.read_bytes(), damaged)
        self.assertFalse((self.root / "broken.txt").exists())
        self.assertEqual(list(self.root.glob(".panshfs-*")), [])

    def test_failed_named_upload_restores_filename_and_leaves_revision(self):
        old = operations.resolve_item(self.api, self.path)
        plain = self.root / "new-data"
        plain.write_bytes(b"replacement")
        saved = self.api.objects[old.docid]
        with patch.object(self.api, "upload", side_effect=OSError("interrupted before writing")):
            with self.assertRaises(OSError):
                operations.upload_named_revision(self.api, old, plain, "sample.txt")
        self.assertEqual(self.api.resolve(old.remote)["docid"], old.docid)
        self.assertEqual(self.api.objects[old.docid], saved)
        self.api.add("Home/sample.txt", b"existing different file")
        with self.assertRaises(FileExistsError):
            operations.upload_named_revision(self.api, old, plain, "sample.txt")
        self.assertEqual(self.api.objects[old.docid], saved)
        self.assertEqual(self.api.objects["Home/sample.txt"][1], b"existing different file")

    def test_edit_preserves_selected_share_key(self):
        recipient = self.keys.generate("Key selected for sharing")
        item = operations.resolve_item(self.api, self.path)
        password = recipient.export_text()
        with self.client() as client:
            sharing._share_file(self.api, client, item, self.keys.snapshot(), FolderShares(self.api, client), password)

        self.enterContext(patch.multiple(fs, PanshAPI=lambda **_: self.api, DATA_DIR=self.sender,
                                         CACHE=self.root / "cache", TMP=self.root / "tmp"))
        ops = fs.PanshFS()
        self.addCleanup(ops.close_resources)
        ops._downloads.close()
        ops._downloads = self.client()
        ops._shares = FolderShares(self.api, ops._downloads)
        file = ops.open("\\sample.txt", 0, fs.WRITE_ACCESS)
        ops.write(file, b"edit", 0, False, False)
        ops.flush(file)
        ops.close(file)

        raw = self.api.objects[self.remote][1]
        header, _ = sharing.shared_file_header(raw[:crypto.HEADER_SIZE], password)
        stored, output = self.root / "stored", self.root / "edited"
        stored.write_bytes(raw)
        crypto.decrypt_file_using_header(stored, output, header)
        self.assertEqual(output.read_bytes(), b"edit" + self.plain[4:])

    def test_real_winfsp_encryption_status_and_file_names(self):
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

        ordinary = point / "original.txt"
        ordinary.write_bytes(self.plain)
        self.assertFalse(ordinary.stat().st_file_attributes & fs.CIPHER_ATTRIBUTE)
        self.keys.set_upload(True, self.key.id)
        plain = point / "copied.txt"
        plain.write_bytes(self.plain)
        payload = self.api.objects["Home/copied.txt.psfenc"][1]
        cloud_before_read = self.api.objects["Home/copied.txt.psfenc"]
        self.assertEqual(plain.read_bytes(), self.plain)
        self.assertEqual(self.api.objects["Home/copied.txt.psfenc"], cloud_before_read)
        self.assertNotIn("Home/copied.txt", self.api.paths)
        self.assertTrue(plain.stat().st_file_attributes & fs.CIPHER_ATTRIBUTE)
        self.assertFalse(plain.stat().st_file_attributes & fs.LOCKED_ATTRIBUTE)
        with plain.open("wb") as out:
            out.write(self.plain[::-1])
            out.flush()
            os.fsync(out.fileno())
            out.seek(0)
            out.write(b"prefix")
        final = b"prefix" + self.plain[::-1][6:]
        self.assertEqual(plain.read_bytes(), final)
        (point / "preserved.txt").write_bytes(payload)
        self.assertEqual(self.api.objects["Home/preserved.txt.psfenc"][1], payload)
        (point / "preserved.txt").rename(point / "renamed.txt")
        self.assertEqual(self.api.resolve("Home/renamed.txt.psfenc")["docid"], "Home/preserved.txt.psfenc")
        self.api.add("Home/sub", None)
        moved_parent = ops._resolve("\\sub")
        self.assertEqual(moved_parent.path, "Home/sub")
        (point / "renamed.txt").rename(point / "sub" / "renamed.txt")
        self.assertEqual((point / "sub" / "renamed.txt").read_bytes(), self.plain)
        blank = point / "blank.txt"
        blank.touch()
        self.assertTrue(blank.stat().st_file_attributes & fs.CIPHER_ATTRIBUTE)
        self.assertEqual(blank.stat().st_size, 0)
        self.keys.remove(self.key.id)
        ops._invalidate()
        with self.assertRaises(fs.NTStatusObjectNameNotFound):
            ops._resolve("\\sub\\renamed.txt")
        unknown = ops._resolve("\\sub\\renamed.txt.psfenc")
        self.assertTrue(unknown.attributes() & fs.CIPHER_ATTRIBUTE)
        self.assertIsNone(unknown.cipher_match)
        locked = point / "sub" / "renamed.txt.psfenc"
        listing = {entry["file_name"] for entry in ops.read_directory(ops._resolve("\\sub"), None)}
        self.assertIn(locked.name, listing)
        self.assertNotIn("renamed.txt", listing)
        self.assertTrue(locked.stat().st_file_attributes & fs.LOCKED_ATTRIBUTE)
        self.assertEqual(locked.read_bytes(), payload)
        with patch.object(operations.httpx, "Client", side_effect=lambda **_: self.client()):
            self.assertEqual(operations.resolve_item(self.api, paths.MOUNT + "\\sub\\renamed.txt.psfenc").docid,
                             "Home/preserved.txt.psfenc")
        self.assertEqual(ops.read(ops.open("\\sub\\renamed.txt.psfenc", 0, 0), 0, len(payload)), payload)
        locked.unlink()
        self.assertNotIn("Home/preserved.txt.psfenc", self.api.objects)

    def test_share_detects_actual_keys_without_rewriting_ciphertext(self):
        self.api.add("Home/Send", None)
        self.api.add("Home/Send/sample.txt.psfenc", self.api.objects[self.remote][1])
        self.api.add("Home/Send/plain.txt", self.plain)
        raw = self.api.objects["Home/Send/sample.txt.psfenc"][1]
        with (patch.object(sharing, "KeyStore", side_effect=lambda: KeyStore(self.sender)),
              patch.object(sharing.httpx, "Client", side_effect=lambda **_: self.client())):
            source = sharing.share_source(self.api, paths.MOUNT + "\\Send")
            self.assertTrue(source.encrypted and source.unlocked)
            self.assertEqual(source.keys, (self.key,))
            self.keys.remove(self.key.id)
            locked = sharing.share_source(self.api, paths.MOUNT + "\\Send")
            self.assertTrue(locked.encrypted)
            self.assertFalse(locked.unlocked)
        self.assertEqual(self.api.objects["Home/Send/sample.txt.psfenc"][1], raw)
        self.assertEqual(self.api.write_count, 0)


if __name__ == "__main__":
    unittest.main()
