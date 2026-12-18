"""Generate the Explorer package logos."""
import sys
from pathlib import Path

from PIL import Image


def main(output: Path) -> None:
    assets = output / "Assets"
    assets.mkdir(parents=True, exist_ok=True)
    root = Path(__file__).resolve().parent.parent
    with Image.open(root / "docs" / "logo.png") as source:
        for name, size in (("Logo", 50), ("Logo150", 150), ("Logo44", 44)):
            source.convert("RGBA").resize((size, size), Image.Resampling.LANCZOS).save(assets / f"{name}.png")

if __name__ == "__main__":
    main(Path(sys.argv[1]))
