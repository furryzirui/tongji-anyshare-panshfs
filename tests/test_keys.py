import tempfile
import unittest
from pathlib import Path

import pansh_crypt as crypto
from pansh_content import encrypt_unless_ciphertext, match_saved_keys
from pansh_keys import KeyState, KeyStore, MASTER, SHARE_PASSWORD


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
        self.assertEqual(self.store.add("Duplicate", second.export_text()), second)
        self.store.set_upload(True, second.id)
        self.assertEqual(reader.snapshot().keys, (first, second))
        self.assertEqual(reader.snapshot().upload_key, second)
        self.assertTrue(reader.snapshot().encrypt_uploads)

        password = "panshfs-fake-share-password"
        payload = ("https://example.test/link/123\r\n链接访问密码：1000\r\n"
                   f"加密分享密码：{password}\r\n")
        imported = reader.add("Shared", payload)
        self.assertEqual(imported.export_text(), password)
        self.assertEqual(imported.kind, SHARE_PASSWORD)
        self.assertNotIn(password, imported.preview())
        self.assertEqual(self.store.snapshot().keys[-1], imported)
        self.assertNotIn(password.encode(), (self.root / "keys.sqlite3").read_bytes())

        self.store.set_upload(True, imported.id)
        self.assertEqual(reader.snapshot().upload_key, imported)
        self.store.remove(imported.id)
        self.assertFalse(reader.snapshot().encrypt_uploads)
        self.assertIsNone(reader.snapshot().upload_key)

        exported = self.store.add("Through a link", f"https://example.test/link/123\n加密分享密钥：{first.export_text()}")
        self.assertEqual(exported, first)
        self.assertEqual(exported.kind, MASTER)

    def test_pasted_text_key_can_encrypt_with_unique_file_salts(self):
        password = self.store.add("Passphrase", "synthetic phrase for testing")
        wrong = self.store.generate("Wrong")
        src, cipher1, cipher2 = (self.root / name for name in ("src", "one", "two"))
        src.write_bytes(b"test data")
        first = crypto.encrypt_file(src, cipher1, password.encryption_key)
        second = crypto.encrypt_file(src, cipher2, password.encryption_key)
        self.assertNotEqual(first.file_id, second.file_id)
        encoded = cipher1.read_bytes()
        self.assertEqual(encoded[9], crypto.PASSPHRASE_HEADER)
        match = match_saved_keys(encoded[:crypto.HEADER_SIZE], len(encoded), KeyState((wrong, password), None, False))
        self.assertEqual(match.key, password)
        self.assertTrue(match.owns_header)
        with self.assertRaises(crypto.WrongPassword):
            crypto.parse_header(encoded, "wrong test phrase")

    def test_encrypted_empty_and_multichunk_files(self):
        a = self.store.generate("First")
        b = self.store.generate("Second")
        src, encrypted, decrypted, shared, duplicate = (
            self.root / name for name in ("src", "encrypted", "decrypted", "shared", "duplicate")
        )
        share_password = self.store.add("Share key", "panshfs-fake-share-password")
        unrelated = self.store.add("Wrong passphrase", "wrong passphrase")
        for plaintext in (b"", bytes(range(251)) * 700):
            with self.subTest(size=len(plaintext)):
                src.write_bytes(plaintext)
                self.assertTrue(encrypt_unless_ciphertext(src, encrypted, b.secret))
                self.assertFalse(encrypt_unless_ciphertext(encrypted, duplicate, a.secret))
                self.assertFalse(duplicate.exists())
                stored = encrypted.read_bytes()
                header = stored[:crypto.HEADER_SIZE]
                self.assertIsNone(match_saved_keys(header, len(stored), KeyState((a,), None, False)))
                match = match_saved_keys(header, len(stored), KeyState((a, b), None, False))
                self.assertIsNotNone(match)
                self.assertEqual(match.key, b)
                self.assertEqual(match.master_key, b.secret)
                self.assertEqual(match.header.plaintext_size, len(plaintext))
                crypto.decrypt_file_using_header(encrypted, decrypted, match.header)
                self.assertEqual(decrypted.read_bytes(), plaintext)

                kdf = {"time_cost": 1, "memory_cost": 1024, "parallelism": 1}
                crypto.patch_share_slot(encrypted, shared, b.secret, share_password.export_text(), "文件.txt", kdf=kdf)
                stored = shared.read_bytes()
                header = stored[:crypto.HEADER_SIZE]
                self.assertIsNone(match_saved_keys(header, len(stored), KeyState((unrelated,), None, False)))
                match = match_saved_keys(header, len(stored), KeyState((a, unrelated, share_password), None, False))
                self.assertIsNotNone(match)
                self.assertIsNone(match.master_key)
                self.assertEqual(match.key, share_password)
                crypto.decrypt_file_using_header(shared, decrypted, match.header)
                self.assertEqual(decrypted.read_bytes(), plaintext)
                if plaintext:
                    offset, length = crypto.CHUNK_SIZE - 10, 35
                    first, last, start, end = crypto.plaintext_range_for_chunks(match.header, offset, length)
                    actual = crypto.decrypt_chunks_slice(match.header, stored[start:end], first, last, offset, length)
                    self.assertEqual(actual, plaintext[offset:offset + length])


if __name__ == "__main__":
    unittest.main()
