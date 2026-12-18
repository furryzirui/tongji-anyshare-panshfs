"""Generate the Explorer package logos."""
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

    icon = Image.new("RGBA", (64, 64))
    draw = ImageDraw.Draw(icon)
    draw.rounded_rectangle((2, 2, 62, 62), radius=15, fill="#08766d", outline="white", width=5)
    draw.arc((30, 10, 50, 32), start=180, end=360, fill="white", width=6)
    draw.line((33, 20, 33, 34), fill="white", width=6)
    draw.rounded_rectangle((15, 32, 44, 53), radius=4, fill="white")
    draw.ellipse((26, 39, 33, 46), fill="#08766d")
    icon.save(output.parent / "unlocked.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64)], bitmap_format="bmp")

if __name__ == "__main__":
    main(Path(sys.argv[1]))
