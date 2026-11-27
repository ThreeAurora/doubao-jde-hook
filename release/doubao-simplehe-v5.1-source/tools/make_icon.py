# -*- coding: utf-8 -*-
"""Generate the Doubao Simple-He app/tray icon."""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
PREVIEW = SRC / "app_icon.png"
ICO = SRC / "app.ico"


def lerp(a, b, t):
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))


def make_icon(size=512):
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    top = (15, 23, 42)
    bottom = (14, 165, 233)
    for y in range(size):
        color = lerp(top, bottom, y / max(1, size - 1))
        draw.line([(0, y), (size, y)], fill=color + (255,))

    mask = Image.new("L", (size, size), 0)
    mask_draw = ImageDraw.Draw(mask)
    radius = int(size * 0.22)
    mask_draw.rounded_rectangle((0, 0, size - 1, size - 1), radius=radius, fill=255)
    image.putalpha(mask)

    draw = ImageDraw.Draw(image)
    inset = int(size * 0.035)
    draw.rounded_rectangle(
        (inset, inset, size - inset, size - inset),
        radius=radius - inset,
        outline=(255, 255, 255, 70),
        width=max(2, size // 128),
    )

    font_path = Path(r"C:\Windows\Fonts\msyhbd.ttc")
    if not font_path.exists():
        font_path = Path(r"C:\Windows\Fonts\simhei.ttf")
    font = ImageFont.truetype(str(font_path), int(size * 0.58))

    text = "鹤"
    bbox = draw.textbbox((0, 0), text, font=font)
    text_w = bbox[2] - bbox[0]
    text_h = bbox[3] - bbox[1]
    x = (size - text_w) / 2 - bbox[0]
    y = (size - text_h) / 2 - bbox[1] - size * 0.015

    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    glow_draw = ImageDraw.Draw(glow)
    for dx, dy, alpha in [(-4, 0, 28), (4, 0, 28), (0, -4, 24), (0, 4, 24)]:
        glow_draw.text((x + dx, y + dy), text, font=font,
                       fill=(255, 255, 255, alpha))
    image.alpha_composite(glow)

    draw = ImageDraw.Draw(image)
    draw.text((x, y), text, font=font, fill=(255, 255, 255, 255))

    bar_w = int(size * 0.20)
    bar_h = max(4, int(size * 0.018))
    bar_x = (size - bar_w) // 2
    bar_y = int(size * 0.78)
    draw.rounded_rectangle(
        (bar_x, bar_y, bar_x + bar_w, bar_y + bar_h),
        radius=bar_h // 2,
        fill=(125, 211, 252, 235),
    )
    return image


def main():
    image = make_icon(512)
    image.save(PREVIEW)
    image.save(
        ICO,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print(PREVIEW)
    print(ICO)


if __name__ == "__main__":
    main()
