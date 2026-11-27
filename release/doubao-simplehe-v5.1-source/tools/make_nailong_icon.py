# -*- coding: utf-8 -*-
"""Build the Nailong exe/tray icon from the supplied transparent PNG."""

from pathlib import Path

from PIL import Image, ImageDraw


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
SOURCE = SRC / "nailong_source.png"
PREVIEW_CREAM = SRC / "nailong_icon_cream.png"
PREVIEW_CLEAR = SRC / "nailong_icon_clear.png"
ICO = SRC / "app.ico"
PREVIEW = SRC / "app_icon.png"


def fit_character(canvas_size=512, margin=42):
    image = Image.open(SOURCE).convert("RGBA")
    bbox = image.getchannel("A").getbbox()
    if bbox:
        image = image.crop(bbox)
    limit = canvas_size - margin * 2
    scale = min(limit / image.width, limit / image.height)
    size = (max(1, round(image.width * scale)), max(1, round(image.height * scale)))
    return image.resize(size, Image.Resampling.LANCZOS)


def make_cream():
    canvas = Image.new("RGBA", (512, 512), (0, 0, 0, 0))
    mask = Image.new("L", (512, 512), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, 511, 511), radius=112, fill=255)
    background = Image.new("RGBA", (512, 512), (255, 248, 232, 255))
    canvas.paste(background, (0, 0), mask)

    draw = ImageDraw.Draw(canvas)
    draw.rounded_rectangle((7, 7, 504, 504), radius=105,
                           outline=(255, 224, 166, 255), width=7)

    character = fit_character()
    x = (512 - character.width) // 2
    y = (512 - character.height) // 2 + 6
    canvas.alpha_composite(character, (x, y))
    return canvas


def make_clear():
    canvas = Image.new("RGBA", (512, 512), (0, 0, 0, 0))
    character = fit_character(margin=24)
    x = (512 - character.width) // 2
    y = (512 - character.height) // 2
    canvas.alpha_composite(character, (x, y))
    return canvas


def main():
    cream = make_cream()
    clear = make_clear()
    cream.save(PREVIEW_CREAM)
    clear.save(PREVIEW_CLEAR)
    cream.save(PREVIEW)
    cream.save(
        ICO,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print(PREVIEW_CREAM)
    print(PREVIEW_CLEAR)
    print(ICO)


if __name__ == "__main__":
    main()
