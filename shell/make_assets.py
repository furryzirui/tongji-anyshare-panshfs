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
    draw.arc((24, 12, 46, 35), start=176, end=358, fill="white", width=5)
    draw.rounded_rectangle((16, 31, 46, 52), radius=4, fill="white")
    draw.ellipse((28, 38, 35, 45), fill="#08766d")
    icon.save(output.parent / "unlocked.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64)])

if __name__ == "__main__":
    main(Path(sys.argv[1]))
