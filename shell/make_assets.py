"""Generate the Explorer package logos."""
import sys
from pathlib import Path

from PIL import Image, ImageDraw


def unlocked_badge(size: int) -> Image.Image:
    # Rasterize the mark for each icon size, rather than shrinking one large
    # image until the shackle and body run into one another.
    side = round(size * (0.66 if size <= 24 else 0.54))
    mark = Image.new("RGBA", (80, 80))
    draw = ImageDraw.Draw(mark)
    draw.rounded_rectangle((1, 1, 78, 78), radius=17, fill="#006b61", outline="white", width=7)
    stroke = 10 if size <= 24 else 8
    shackle = (29, 41, 29, 26, 31, 21, 36, 17, 45, 16, 54, 19, 58, 25)
    draw.line(shackle, fill="white", width=stroke, joint="curve")
    draw.rounded_rectangle((16, 42, 58, 67), radius=5, fill="white")
    draw.rectangle((33, 50, 41, 59), fill="#006b61")
    canvas = Image.new("RGBA", (size, size))
    canvas.alpha_composite(mark.resize((side, side), Image.Resampling.LANCZOS), (0, size - side))
    return canvas


def main(output: Path) -> None:
    assets = output / "Assets"
    assets.mkdir(parents=True, exist_ok=True)
    root = Path(__file__).resolve().parent.parent
    with Image.open(root / "docs" / "logo.png") as source:
        for name, size in (("Logo", 50), ("Logo150", 150), ("Logo44", 44)):
            source.convert("RGBA").resize((size, size), Image.Resampling.LANCZOS).save(assets / f"{name}.png")

    sizes = (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)
    frames = [unlocked_badge(size) for size in sizes]
    frames[-1].save(output.parent / "unlocked-corner.ico", sizes=[frame.size for frame in frames],
                    append_images=frames[:-1], bitmap_format="bmp")

if __name__ == "__main__":
    main(Path(sys.argv[1]))
