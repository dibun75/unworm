"""Fades the shadows out at the picture's edges and saves a small WebP.

uv run --with pillow --with numpy site/art/finish.py OUT.webp IN.png... [--width N] [--fps N]
More than one input makes a looping animation.
"""

import argparse

import numpy as np
from PIL import Image

parser = argparse.ArgumentParser()
parser.add_argument("out")
parser.add_argument("images", nargs="+")
parser.add_argument("--width", type=int)
parser.add_argument("--fps", type=float, default=12)
parser.add_argument("--quality", type=int, default=84)
parser.add_argument("--fade", type=float, default=0.16)
parser.add_argument("--moving", type=float, nargs=4, metavar=("X0", "Y0", "X1", "Y1"),
                    help="only this part changes between frames, as fractions; keeps the file small")
options = parser.parse_args()

frames, first = [], None
for name in options.images:
    pixels = np.asarray(Image.open(name).convert("RGBA")).astype(float)
    h, w = pixels.shape[:2]
    if options.moving:
        first = pixels if first is None else first
        x0, y0, x1, y1 = (v * s for v, s in zip(options.moving, (w, h, w, h)))
        soft = 0.03 * w
        gx = np.clip(np.minimum(np.arange(w) - x0, x1 - np.arange(w)) / soft, 0, 1)
        gy = np.clip(np.minimum(np.arange(h) - y0, y1 - np.arange(h)) / soft, 0, 1)
        moving = (gx[None, :] * gy[:, None])[..., None]
        changed = np.abs(pixels - first).max(axis=2, keepdims=True) > 6  # ignore render noise
        pixels = np.where(changed, first + (pixels - first) * moving, first)
    edge = options.fade * min(w, h)
    x = np.minimum(np.arange(w), np.arange(w)[::-1]) / edge
    y = np.minimum(np.arange(h), np.arange(h)[::-1]) / edge
    ramp = np.clip(np.minimum(x[None, :], 1) * np.minimum(y[:, None], 1), 0, 1)
    ramp = ramp * ramp * (3 - 2 * ramp)
    alpha = pixels[..., 3] / 255
    solid = np.clip((alpha - 0.75) / 0.2, 0, 1)  # objects stay, only shadows fade
    pixels[..., 3] = 255 * alpha * (solid + (1 - solid) * ramp)
    image = Image.fromarray(pixels.round().astype("uint8"), "RGBA")
    if options.width:
        image = image.resize((options.width, round(h * options.width / w)), Image.LANCZOS)
    frames.append(image)
extra = dict(save_all=True, append_images=frames[1:], duration=round(1000 / options.fps), loop=0, minimize_size=True, alpha_quality=80) if len(frames) > 1 else {}
frames[0].save(options.out, quality=options.quality, method=6, **extra)
