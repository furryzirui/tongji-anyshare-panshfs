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
    # The shell can draw an overlay on a full icon-sized canvas. Keep the
    # mark itself in the lower left and leave the rest transparent.
    canvas = Image.new("RGBA", (256, 256))
    badge = icon.resize((108, 108), Image.Resampling.LANCZOS)
    canvas.alpha_composite(badge, (0, canvas.height - badge.height))
    sizes = (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)
    canvas.save(output.parent / "unlocked-corner.ico", sizes=[(size, size) for size in sizes], bitmap_format="bmp")

if __name__ == "__main__":
    main(Path(sys.argv[1]))
