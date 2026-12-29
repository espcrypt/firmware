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
# The drawings of Lucide (LUCIDE.txt), 24 by 24, all lines. What the second
# text draws is lightly filled as well.
BOX = "M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"
ROUND = "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z"
BODY = "M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z"
CARD = "M4 6h16a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z"
GLASS = "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z"
EYE = "M2.062 12.348a1 1 0 0 1 0-.696 10.750 10.750 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.750 10.750 0 0 1-19.876 0z"
SUN = "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8z"
CHIP = "M6 4h12a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z"
SHEET = "M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z"
ICONS = [
    ("M15 18l-6-6 6-6", ""),  # back
    ("M7 11V7a5 5 0 0 1 10 0v4M12 15.500v2", BODY),  # lock
    ("M16.500 7.500h.01", "M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.500 6.500 0 1 0-4-4z"),  # key
    ("M12 6v6l4 2", ROUND),  # clock
    ("M14 2v5a1 1 0 0 0 1 1h5M8 13h8M8 17h5", SHEET),  # file
    ("M9 12l2 2 4-4", "M20 13c0 5-3.500 7.500-7.660 8.950a1 1 0 0 1-.670-.010C7.500 20.500 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.500-1.200 6.240-2.720a1.170 1.170 0 0 1 1.520 0C14.510 3.810 17 5 19 5a1 1 0 0 1 1 1z"),  # shield
    ("M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z", "M12.220 2h-.440a2 2 0 0 0-2 2v.180a2 2 0 0 1-1 1.730l-.430.250a2 2 0 0 1-2 0l-.150-.080a2 2 0 0 0-2.730.730l-.220.380a2 2 0 0 0 .730 2.730l.150.100a2 2 0 0 1 1 1.720v.510a2 2 0 0 1-1 1.740l-.150.090a2 2 0 0 0-.730 2.730l.220.380a2 2 0 0 0 2.730.730l.150-.080a2 2 0 0 1 2 0l.430.250a2 2 0 0 1 1 1.730V20a2 2 0 0 0 2 2h.440a2 2 0 0 0 2-2v-.180a2 2 0 0 1 1-1.730l.430-.250a2 2 0 0 1 2 0l.150.080a2 2 0 0 0 2.730-.730l.220-.390a2 2 0 0 0-.730-2.730l-.150-.080a2 2 0 0 1-1-1.740v-.500a2 2 0 0 1 1-1.740l.150-.090a2 2 0 0 0 .730-2.730l-.220-.380a2 2 0 0 0-2.730-.730l-.150.080a2 2 0 0 1-2 0l-.430-.250a2 2 0 0 1-1-1.730V4a2 2 0 0 0-2-2z"),  # settings
    ("M2 8.820a15 15 0 0 1 20 0M5 12.859a10 10 0 0 1 14 0M8.500 16.429a5 5 0 0 1 7 0M12 20h.01", ""),  # wifi
    ("M7 7l10 10-5 5V2l5 5L7 17", ""),  # bluetooth
    ("M21 21l-4.340-4.340", GLASS),  # search
    ("M12 5v14M5 12h14", ""),  # plus
    ("M12 19V5M5 12l7-7 7 7", ""),  # up
    ("M12 5v14M19 12l-7 7-7-7", ""),  # down
    ("M20 6L9 17l-5-5", ""),  # check
    ("M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z", EYE),  # eye
    ("M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.490M14.084 14.158a3 3 0 0 1-4.242-4.242M17.479 17.499a10.750 10.750 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.750 10.750 0 0 1 4.446-5.143M2 2l20 20", ""),  # hidden
    ("M12 9l6 6M18 9l-6 6", "M10 5a2 2 0 0 0-1.344.519l-6.328 5.740a1 1 0 0 0 0 1.481l6.328 5.741A2 2 0 0 0 10 19h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2z"),  # erase
    ("", "M9 13a1 1 0 0 0-1-1H5.061a1 1 0 0 1-.750-1.811l6.836-6.835a1.207 1.207 0 0 1 1.707 0l6.835 6.835a1 1 0 0 1-.750 1.811H16a1 1 0 0 0-1 1v6a1 1 0 0 1-1 1h-4a1 1 0 0 1-1-1z"),  # shift
    ("M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M10 11v6M14 11v6", "M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6z"),  # trash
    ("M15 5l4 4", "M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.500.830l-1.321 4.352a.500.500 0 0 0 .623.622l4.353-1.320a2 2 0 0 0 .830-.497z"),  # edit
    ("M12 2v10M18.400 6.600a9 9 0 1 1-12.770.040", ""),  # power
    ("M12 9v4M12 17h.01", "M21.730 18l-8-14a2 2 0 0 0-3.480 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.730-3z"),  # warning
    ("M8 21h8M12 17v4", "M4 3h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"),  # computer
    ("M3 12a9 9 0 0 1 9-9 9.750 9.750 0 0 1 6.740 2.740L21 8M21 3v5h-5M21 12a9 9 0 0 1-9 9 9.750 9.750 0 0 1-6.740-2.740L3 16M8 16H3v5", ""),  # again
    ("M9 18l6-6-6-6", ""),  # chevron
    ("M7 12h.01M12 12h.01M17 12h.01", CARD),  # password
    ("M12 2a14.500 14.500 0 0 0 0 20 14.500 14.500 0 0 0 0-20M2 12h20", ROUND),  # language
    ("M12 2v2M12 20v2M4.930 4.930l1.410 1.410M17.660 17.660l1.410 1.410M2 12h2M20 12h2M6.340 17.660l-1.410 1.410M19.070 4.930l-1.410 1.410", SUN),  # light
    ("M9 9h6v6H9zM15 2v2M15 20v2M2 15h2M2 9h2M20 15h2M20 9h2M9 2v2M9 20v2", CHIP),  # chip
    ("M12 10a2 2 0 0 0-2 2c0 1.020-.100 2.510-.260 4M14 13.120c0 2.380 0 6.380-1 8.880M17.290 21.020c.120-.600.430-2.300.500-3.020M2 12a10 10 0 0 1 18-6M2 16h.01M21.800 16c.200-2 .131-5.354 0-6M5 19.500C5.500 18 6 15 6 12a6 6 0 0 1 .340-2M8.650 22c.210-.660.450-1.320.570-2M9 6.800a6 6 0 0 1 9 5.200v2", ""),  # finger
    ("M7.500 7.500h.01M7.900 7.900l2.700 2.700M16.500 7.500h.01M13.400 10.600l2.700-2.700M7.500 16.500h.01M7.900 16.100l2.700-2.700M16.500 16.500h.01M13.400 13.400l2.700 2.700M12 14a2 2 0 1 0 0-4 2 2 0 0 0 0 4z", BOX),  # vault
    ("M7 11V7a5 5 0 0 1 9.900-1", BODY),  # open
    ("", "M15.390 4.390a1 1 0 0 0 1.680-.474 2.500 2.500 0 1 1 3.014 3.015 1 1 0 0 0-.474 1.680l1.683 1.682a2.414 2.414 0 0 1 0 3.414L19.610 15.390a1 1 0 0 1-1.680-.474 2.500 2.500 0 1 0-3.014 3.015 1 1 0 0 1 .474 1.680l-1.683 1.682a2.414 2.414 0 0 1-3.414 0L8.610 19.610a1 1 0 0 0-1.680.474 2.500 2.500 0 1 1-3.014-3.015 1 1 0 0 0 .474-1.680l-1.683-1.682a2.414 2.414 0 0 1 0-3.414L4.390 8.610a1 1 0 0 1 1.680.474 2.500 2.500 0 1 0 3.014-3.015 1 1 0 0 1-.474-1.680l1.683-1.682a2.414 2.414 0 0 1 3.414 0z"),  # extension
    ("", "M4 14a1 1 0 0 1-.780-1.630l9.900-10.200a.500.500 0 0 1 .860.460l-1.920 6.020A1 1 0 0 0 13 10h7a1 1 0 0 1 .780 1.630l-9.900 10.200a.500.500 0 0 1-.860-.460l1.920-6.020A1 1 0 0 0 11 14z"),  # action
    ("M8 6v4M12 6v4M16 6v4", "M10 2h8a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8z"),  # card
    ("", "M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.900a2 2 0 0 1-1.690-.900L9.600 3.900A2 2 0 0 0 7.930 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2z"),  # folder
    ("M4 16a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2", "M10 8h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H10a2 2 0 0 1-2-2V10a2 2 0 0 1 2-2z"),  # copy
    ("M5 12h14M12 5l7 7-7 7", ""),  # move
    ("M18 6L6 18M6 6l12 12", ""),  # cancel
    ("M9 12l2 2 4-4", BOX),  # choose
    ("M12 3v12M7 10l5 5 5-5", "M3 15v4a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-4"),  # keep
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


def points(part, scale):
    """Places along one line, close to each other."""
    count = max(2, int(part.length() * 12))
    return [(p.x * scale, p.y * scale) for p in (part.point(i / count) for i in range(count + 1))]


def icon(lines, filled, size, width):
    """A drawing of 24 by 24 in lines of one width."""
    big = 8 * size
    image = Image.new("L", (big, big))
    draw = ImageDraw.Draw(image)
    scale, r = big / 24, width * big / 48
    if filled:
        draw.polygon(points(Drawing(filled), scale), fill=64)
    for part in Drawing(lines + filled).as_subpaths():
        for x, y in points(Drawing(part), scale):
            draw.ellipse((x - r, y - r, x + r, y + r), fill=255)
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


def icons(size, width):
    return [(ICON + i, icon(*drawing, size, width)) for i, drawing in enumerate(ICONS)]


save("icons.bin", 24, 24, [*icons(24, 2), (LOGO, logo(mark, 52))])
save("big.bin", 36, 36, icons(36, 1.75))
