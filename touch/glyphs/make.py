"""Makes the letters and icons for the screen: python make.py <folder with
IBMPlexMono-Medium.ttf and IBMPlexMono-SemiBold.ttf> <logo.txt of the app>.
Needs pillow and svgelements. The result is in git, so a build does not need
this."""

import struct
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from svgelements import Path as Drawing

HERE = Path(__file__).resolve().parent
LETTERS = [*range(0x20, 0x7F), *range(0xA1, 0x100), *map(ord, "ŒœŸ–—‘’“”„•…€←→")]
DIGITS = [ord(c) for c in " 0123456789:%"]
# The drawings of the app (ui/src/icon.rs there), 24 by 24, all lines.
ICONS = [
    "M15 6l-6 6 6 6",  # back
    "M7 11V8a5 5 0 0 1 10 0v3M5 11h14v9H5z",  # lock
    "M14 10a4 4 0 1 1-4-4 4 4 0 0 1 4 4zm-1 3l7 7m-3-3l2-2m-5-1l2-2",  # key
    "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zm0-13v4l3 2",  # clock
    "M14 3H6v18h12V7zm0 0v4h4",  # file
    "M12 3l8 3v6c0 4.5-3.5 7.8-8 9-4.5-1.2-8-4.5-8-9V6z",  # shield
    "M4 7h9m4 0h3M4 17h3m4 0h9M13 4v6M7 14v6",  # settings
    "M2 8.5a15 15 0 0 1 20 0M5 12a10 10 0 0 1 14 0M8.5 15.5a5 5 0 0 1 7 0M12 19h.01",  # wifi
    "M7 8l10 8-5 4V4l5 4L7 16",  # bluetooth
    "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zm5-2l4 4",  # search
    "M12 5v14M5 12h14",  # plus
    "M12 19V5m0 0l-6 6m6-6l6 6",  # up
    "M12 5v14m0 0l-6-6m6 6l6-6",  # down
    "M5 12l5 5L20 7",  # check
    "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zm10 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",  # eye
    "M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4M6.5 6.6C3.6 8.5 2 12 2 12s3.5 7 10 7a9.8 9.8 0 0 0 5-1.4M9.9 9.9a3 3 0 0 0 4.2 4.2",  # hidden
    "M9 5h12v14H9l-6-7zM12 9l6 6M18 9l-6 6",  # erase
    "M12 4l-8 8h5v7h6v-7h5z",  # shift
    "M4 7h16M10 11v6m4-6v6M6 7l1 13h10l1-13M9 7V4h6v3",  # trash
    "M4 20h4L19 9l-4-4L4 16zM13 7l4 4",  # edit
    "M12 3v9M7 6.5a8 8 0 1 0 10 0",  # power
    "M12 4L2 20h20zm0 6v4m0 3h.01",  # warning
    "M3 5h18v11H3zM8 20h8M12 16v4",  # computer
    "M4 4v6h6M20 20v-6h-6M5 14a8 8 0 0 0 14 3M19 10A8 8 0 0 0 5 7",  # again
    "M9 6l6 6-6 6",  # chevron
    "M3 7h18v10H3zM7 12h.01M11 12h.01M15 12h.01",  # password
    "M4 14h16M8 10h.01M12 10h.01M16 10h.01M3 6h18v12H3zM8 14h8",  # keyboard
    "M6 3h.01M12 3h.01M18 3h.01M6 9h.01M12 9h.01M18 9h.01M6 15h.01M12 15h.01M18 15h.01M12 21h.01",  # pad
    "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18",  # language
    "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2",  # light
    "M4 5h16v14H4zM4 14h16M8 17h.01",  # storage
    "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c0-5 3.500-7 8-7s8 2 8 7",  # person
]
ICON = 0xE000
LOGO = 0xE100


def packed(image):
    """The part of a picture with something on it, 4 bits for a point."""
    box = image.getbbox()
    if not box:
        return (0, 0, 0, 0), b""
    x, y, right, bottom = box
    part = image.crop(box)
    data = bytearray()
    for row in range(part.height):
        line = [(part.getpixel((column, row)) + 8) // 17 for column in range(part.width)]
        line += [0] * (len(line) % 2)
        data += bytes(a << 4 | b for a, b in zip(line[::2], line[1::2]))
    return (x, y, right - x, bottom - y), bytes(data)


def save(name, advance, line, glyphs):
    """advance, line height, number of glyphs; then for each its code, place,
    size and where its points start; then the points."""
    table, points = bytearray(), bytearray()
    for code, image in sorted(glyphs):
        (x, y, w, h), data = packed(image)
        table += struct.pack("<HBBBBH", code, x, y, w, h, len(points))
        points += data
    assert len(points) < 1 << 16
    (HERE / name).write_bytes(struct.pack("<BBH", advance, line, len(glyphs)) + table + points)


def letters(name, font, advance, line, codes):
    font = ImageFont.truetype(str(font), advance / 0.6)
    up, down = font.getmetrics()
    base = round((line + up - down) / 2)
    glyphs = []
    for code in codes:
        image = Image.new("L", (advance + 4, line))
        ImageDraw.Draw(image).text((0, base), chr(code), font=font, fill=255, anchor="ls")
        glyphs.append((code, image))
    save(name, advance, line, glyphs)


def lines(path, size, width):
    """A drawing of 24 by 24 in lines of one width."""
    big = 8 * size
    image = Image.new("L", (big, big))
    draw = ImageDraw.Draw(image)
    scale, r = big / 24, width * big / 48
    for part in Drawing(path).as_subpaths():
        part = Drawing(part)
        count = max(2, int(part.length() * 12))
        for i in range(count + 1):
            p = part.point(i / count)
            draw.ellipse((p.x * scale - r, p.y * scale - r, p.x * scale + r, p.y * scale + r), fill=255)
    return image.resize((size, size), Image.LANCZOS)


def logo(path, height):
    """The mark of the app: what lies inside an even number of outlines is
    not part of it."""
    left, top, wide, high = 94, 58, 353, 244
    scale = 8 * height / high
    size = (round(wide * scale), 8 * height)
    image = Image.new("1", size)
    for part in Drawing(path).as_subpaths():
        points = [((p.x - left) * scale, (p.y - top) * scale) for p in Drawing(part).as_points()]
        inside = Image.new("1", size)
        ImageDraw.Draw(inside).polygon(points, fill=1)
        image = Image.composite(image.point(lambda v: not v), image, inside)
    return image.convert("L").resize((size[0] // 8, height), Image.LANCZOS)


fonts, mark = Path(sys.argv[1]), Path(sys.argv[2]).read_text()
medium, bold = fonts / "IBMPlexMono-Medium.ttf", fonts / "IBMPlexMono-SemiBold.ttf"
letters("small.bin", medium, 7, 16, LETTERS)
letters("body.bin", medium, 8, 18, LETTERS)
letters("title.bin", bold, 9, 20, LETTERS)
letters("large.bin", medium, 11, 24, LETTERS)
letters("digits.bin", bold, 20, 40, DIGITS)
icons = [(ICON + i, lines(path, 22, 1.75)) for i, path in enumerate(ICONS)]
save("icons.bin", 22, 22, [*icons, (LOGO, logo(mark, 52))])
