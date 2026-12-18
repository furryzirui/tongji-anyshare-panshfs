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
                        face = icon.ico.getimage((size, size)).getchannel("A")
                        left, top, right, bottom = face.getbbox()
                        side = round(size * (0.66 if size <= 24 else 0.54))
                        self.assertGreaterEqual(top, size - side)
                        self.assertLessEqual(right, side)
                        self.assertGreaterEqual(bottom, size - 2)
                        if size <= 24:
                            visible = face.point(lambda alpha: 255 if alpha >= 96 else 0)
                            x0, y0, x1, y1 = visible.getbbox()
                            self.assertLessEqual(left, 1)
                            self.assertGreaterEqual(x1 - x0, side - 1)
                            self.assertGreaterEqual(y1 - y0, side - 1)
