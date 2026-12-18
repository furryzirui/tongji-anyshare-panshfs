import tempfile
import unittest
from pathlib import Path

import pansh_crypt as crypto
from pansh_content import encrypt_unless_ciphertext, match_header
from pansh_keys import KeyStore


class KeyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = KeyStore(self.root)
        self.addCleanup(self.store.close)

    def test_reload_keys_and_upload_settings(self):
        reader = KeyStore(self.root)
        self.addCleanup(reader.close)
        self.assertEqual(reader.snapshot().keys, ())
        first = self.store.generate("First")
        second = self.store.generate("Second")
        self.assertEqual(self.store.import_key("Duplicate", second.export_text()), second)
        self.store.select_upload_key(second.id)
        self.assertTrue(self.store.toggle_upload())
        self.assertEqual(reader.snapshot().keys, (first, second))
        self.assertEqual(reader.snapshot().upload_key, second)
        self.assertTrue(reader.snapshot().encrypt_uploads)

        password = "panshfs-fake-share-password"
        payload = ("https://example.test/link/123\r\n链接访问密码：1000\r\n"
                   f"加密分享密码：{password}\r\n")
        imported = reader.import_share("Shared", payload)
        self.assertEqual(imported.export_text(), password)
        self.assertEqual(self.store.snapshot().keys[-1], imported)
        self.assertNotIn(password.encode(), (self.root / "keys.sqlite3").read_bytes())

        self.store.remove(second.id)
        self.assertFalse(reader.snapshot().encrypt_uploads)
        self.assertIsNone(reader.snapshot().upload_key)

    def test_encrypted_empty_and_multichunk_files(self):
        a = self.store.generate("First")
        b = self.store.generate("Second")
        src, encrypted, decrypted, shared, duplicate = (
            self.root / name for name in ("src", "encrypted", "decrypted", "shared", "duplicate")
        )
        share_password = "panshfs-fake-share-password"
        for plaintext in (b"", bytes(range(251)) * 700):
            with self.subTest(size=len(plaintext)):
                src.write_bytes(plaintext)
                self.assertTrue(encrypt_unless_ciphertext(src, encrypted, b.secret))
                self.assertFalse(encrypt_unless_ciphertext(encrypted, duplicate, a.secret))
                self.assertFalse(duplicate.exists())
                stored = encrypted.read_bytes()
                header = stored[:crypto.HEADER_SIZE]
                self.assertIsNone(match_header(header, len(stored), (a.secret,)))
                match = match_header(header, len(stored), (a.secret, b.secret))
                self.assertIsNotNone(match)
                self.assertEqual(match.master_key, b.secret)
                self.assertEqual(match.header.plaintext_size, len(plaintext))
                crypto.decrypt_file_using_header(encrypted, decrypted, match.header)
                self.assertEqual(decrypted.read_bytes(), plaintext)

                kdf = {"time_cost": 1, "memory_cost": 1024, "parallelism": 1}
                crypto.patch_share_slot(encrypted, shared, b.secret, share_password, "文件.txt", kdf=kdf)
                stored = shared.read_bytes()
                header = stored[:crypto.HEADER_SIZE]
                self.assertIsNone(match_header(header, len(stored), (), ("wrong-password",)))
                match = match_header(header, len(stored), (a.secret,), ("wrong-password", share_password))
                self.assertIsNotNone(match)
                self.assertIsNone(match.master_key)
                self.assertEqual(match.shared_name, "文件.txt")
                crypto.decrypt_file_using_header(shared, decrypted, match.header)
                self.assertEqual(decrypted.read_bytes(), plaintext)
                if plaintext:
                    offset, length = crypto.CHUNK_SIZE - 10, 35
                    first, last, start, end = crypto.plaintext_range_for_chunks(match.header, offset, length)
                    actual = crypto.decrypt_chunks_slice(match.header, stored[start:end], first, last, offset, length)
                    self.assertEqual(actual, plaintext[offset:offset + length])


if __name__ == "__main__":
    unittest.main()
