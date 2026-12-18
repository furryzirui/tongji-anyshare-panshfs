"""Generate panshfs.ico for the Explorer verb and the share dialog."""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
ICO = ROOT / "panshfs.ico"
SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]


def draw(size: int) -> Image.Image:
    scale = size / 64.0
    pad = max(1, int(2 * scale))
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    canvas = ImageDraw.Draw(image)
    canvas.rounded_rectangle(
        (pad, pad, size - pad - 1, size - pad - 1),
        radius=max(2, int(12 * scale)),
        fill=(30, 110, 220, 255),
    )
    try:
        font = ImageFont.truetype("arialbd.ttf", max(8, int(38 * scale)))
    except OSError:
        font = ImageFont.load_default()
    bbox = canvas.textbbox((0, 0), "P", font=font)
    width = bbox[2] - bbox[0]
    height = bbox[3] - bbox[1]
    canvas.text(
        ((size - width) / 2 - bbox[0], (size - height) / 2 - bbox[1]),
        "P",
        fill=(255, 255, 255, 255),
        font=font,
    )
    return image


def main() -> None:
    draw(256).save(ICO, format="ICO", sizes=SIZES)
    print(ICO)


if __name__ == "__main__":
    main()
