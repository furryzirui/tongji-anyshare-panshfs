import tempfile
import unittest
from pathlib import Path

from PIL import Image

from shell.make_assets import main


class ExplorerBadgeTests(unittest.TestCase):
    def test_badge_leaves_details_view_icon_visible(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            main(work / "package")
            with Image.open(work / "unlocked-corner.ico") as icon:
                for size in (16, 20, 24, 32, 48, 256):
                    with self.subTest(size=size):
                        self.assertIn((size, size), icon.ico.sizes())
                        face = icon.ico.getimage((size, size)).convert("RGBA").getchannel("A")
                        left, top, right, bottom = face.getbbox()
                        self.assertGreaterEqual(top, size // 2)
                        self.assertLessEqual(right, size // 2)
                        self.assertLessEqual(left, 2)
                        self.assertGreaterEqual(bottom, size - 2)
