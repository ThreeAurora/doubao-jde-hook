# -*- coding: utf-8 -*-
"""生成简单鹤外挂的托盘图标 icon.ico（纯 Pillow，无第三方依赖）。

设计：深青圆角方块 + 白色「鹤」字，小尺寸下依然可辨。
用法: python scripts/make_icon.py
产物:
    外挂/icon.ico           多尺寸 ICO（托盘用，打包进 exe）
    cache/tmp/icon_preview.png  256px 预览（看效果用，不入库）
"""
import os
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT_ICO = os.path.join(ROOT, '外挂', 'icon.ico')
PREVIEW = r'E:\CCSpace\cache\tmp\icon_preview.png'

# 品牌色：豆包深青
BG = (12, 143, 134, 255)        # 深青
BG_EDGE = (8, 115, 108, 255)    # 边缘略深，立体感
FG = (255, 255, 255, 255)       # 白色字

FONT = r'C:\Windows\Fonts\simhei.ttf'   # 黑体，小尺寸最清晰


def make(size):
    """画一张 size×size 的图标。"""
    img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    r = max(2, int(size * 0.22))
    d.rounded_rectangle((0, 0, size - 1, size - 1), radius=r, fill=BG)
    # 顶部一条高光，玻璃质感
    hl = int(size * 0.34)
    d.rounded_rectangle((0, 0, size - 1, hl - 1), radius=r, fill=BG_EDGE)
    # 中央「鹤」字
    fs = int(size * 0.72)
    font = ImageFont.truetype(FONT, fs)
    # 描边增强小尺寸对比（白字 + 细深边）
    pass
    bw, bh = d.textbbox((0, 0), '鹤', font=font)[2:]
    d.text(((size - bw) / 2, (size - bh) / 2 - int(size * 0.04)), '鹤',
           font=font, fill=FG)
    return img


def main():
    os.makedirs(os.path.dirname(OUT_ICO), exist_ok=True)
    imgs = [make(s) for s in (16, 20, 24, 32, 48, 64, 128, 256)]
    # ICO 按尺寸倒序排，最大放最后（系统优先挑大的）
    imgs[-1].save(OUT_ICO, format='ICO', sizes=[(i.width, i.height) for i in imgs[::-1]])
    imgs[-1].save(PREVIEW)
    print('[ok]', OUT_ICO)
    print('[ok]', PREVIEW)


if __name__ == '__main__':
    main()