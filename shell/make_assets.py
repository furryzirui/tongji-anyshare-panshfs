"""Generate package logos and a high-contrast encryption overlay icon."""
import sys
from pathlib import Path

from PIL import Image, ImageDraw


def main(output: Path) -> None:
    assets = output / "Assets"
    assets.mkdir(parents=True, exist_ok=True)
    root = Path(__file__).resolve().parent.parent
    with Image.open(root / "docs" / "logo.png") as source:
        for name, size in (("Logo", 50), ("Logo150", 150), ("Logo44", 44)):
            source.convert("RGBA").resize((size, size), Image.Resampling.LANCZOS).save(assets / f"{name}.png")

    lock = Image.new("RGBA", (64, 64))
    draw = ImageDraw.Draw(lock)
    draw.ellipse((2, 2, 62, 62), fill="#123b68", outline="#ffffff", width=4)
    draw.rounded_rectangle((22, 12, 42, 41), radius=9, outline="#ffffff", width=5)
    draw.rounded_rectangle((17, 28, 47, 49), radius=3, fill="#ffffff")
    draw.ellipse((29, 34, 35, 40), fill="#123b68")
    draw.rectangle((31, 38, 33, 44), fill="#123b68")
    lock.save(output / "lock.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64)])


if __name__ == "__main__":
    main(Path(sys.argv[1]))
