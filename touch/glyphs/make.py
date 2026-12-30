"""Makes the letters and signs for the screen: python make.py <Inter.ttf, the
one with all weights> <folder with IBMPlexMono-Medium.ttf and
IBMPlexMono-SemiBold.ttf> <folder ui of the app>. Needs pillow and svgelements.
The result is in git, so a build does not need this."""

import re
import struct
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
from svgelements import Path as Drawing

HERE = Path(__file__).resolve().parent
LETTERS = [*range(0x20, 0x7F), *range(0xA1, 0x100), *map(ord, "ŒœŸ–—‘’“”„•…€←→")]
DIGITS = [ord(c) for c in " 0123456789:%"]
# The signs of the keyboard; all others are the ones of the app. What the
# second text draws is lightly filled as well.
KEYS = [
    ("M12 9l6 6M18 9l-6 6", "M10 5a2 2 0 0 0-1.344.519l-6.328 5.740a1 1 0 0 0 0 1.481l6.328 5.741A2 2 0 0 0 10 19h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2z"),  # erase
    ("", "M9 13a1 1 0 0 0-1-1H5.061a1 1 0 0 1-.750-1.811l6.836-6.835a1.207 1.207 0 0 1 1.707 0l6.835 6.835a1 1 0 0 1-.750 1.811H16a1 1 0 0 0-1 1v6a1 1 0 0 1-1 1h-4a1 1 0 0 1-1-1z"),  # shift
    ("M12 5v14m0 0l-6-6m6 6l6-6", ""),  # down, like the UP of the app
]
# In the order of `Icon` in kit.rs, after those of the keyboard.
ICONS = (
    "MORE CHEVRON BACK SLIDERS LOCK UNLOCK CLOCK CODE TERMINAL VM KEY CHIP SHIELD SYNC WIFI BLUETOOTH LIST COPY CHECK X "
    "PLUS TRASH EDIT DOWNLOAD UPLOAD UP FOLDER FILE EYEOFF EYE POWER BOLT WARNING INFO PASSWORD DISK SERVER SEARCH CARD WIFIOFF"
).split()
FIRST = 0xE000
LOGO = 0xE100
# A letter may begin a little before its place.
BEFORE = 2
EXACT = 32


def lines(image):
    """The part of a picture with something on it, 0 to 15 for a point."""
    box = image.getbbox()
    if not box:
        return (0, 0, 0, 0), []
    x, y, right, bottom = box
    part = image.crop(box)
    rows = [[(part.getpixel((column, row)) + 8) // 17 for column in range(part.width)] for row in range(part.height)]
    return (x, y, right - x, bottom - y), rows


def around(rows):
    """Every point, with a number for what is left of it and above it."""
    level = lambda ink: 0 if ink == 0 else 3 if ink == 15 else 1 if ink < 8 else 2
    for y, row in enumerate(rows):
        above = [*rows[y - 1], 0] if y else [0] * (len(row) + 1)
        for x, ink in enumerate(row):
            yield level(row[x - 1] if x else 0) * 16 + level(above[x]) * 4 + level(above[x + 1]), ink


def steps(ink):
    """The questions that lead to a point, with their answers: is there
    anything, is it full, and then its four bits."""
    yield 0, ink > 0
    if ink:
        yield 1, ink == 15
        if ink < 15:
            node = 1
            for bit in (3, 2, 1, 0):
                yield 1 + node, ink >> bit & 1
                node = node * 2 | ink >> bit & 1


QUESTIONS = 17
# Most of the text and the icons are in these. They are not packed: unpacking
# takes much longer than drawing, and somebody notices that on every page.
PLAIN = {"small.bin", "body.bin", "title.bin", "icons.bin"}
found = []


def save(name, line, glyphs):
    found.append((name, line, [(code, advance, *lines(image)) for code, advance, image in sorted(glyphs, key=lambda g: g[0])]))


def write():
    """Line height and number of glyphs; then for each its code, place, size,
    how far the next one is and where its points start; then the points, that
    are packed with an arithmetic coder. How likely an answer is no, of 256,
    is in odds.bin, the same for all. Those of PLAIN have two points in a byte."""
    count = [[1, 1] for _ in range(64 * QUESTIONS)]
    for _, _, glyphs in found:
        for *_, rows in glyphs:
            for place, ink in around(rows):
                for step, answer in steps(ink):
                    count[place * QUESTIONS + step][answer] += 1
    odds = [min(255, max(1, round(256 * no / (no + yes)))) for no, yes in count]
    (HERE / "odds.bin").write_bytes(bytes(odds))
    for name, line, glyphs in found:
        table, points = bytearray(), bytearray()
        for code, advance, (x, y, w, h), rows in glyphs:
            table += struct.pack("<HBBBBBxH", code, x, y, w, h, advance, len(points))
            points += plain(rows) if name in PLAIN else packed(rows, odds)
        if name not in PLAIN:
            # The last one is read a little further than it is.
            points += bytes(4)
        assert len(points) < 1 << 16
        (HERE / name).write_bytes(struct.pack("<BBH", line, name in PLAIN, len(glyphs)) + table + points)


def plain(rows):
    return b"".join(bytes(a << 4 | b for a, b in zip(row[::2], [*row[1::2], 0])) for row in rows)


def packed(rows, odds):
    if not rows:
        return b""
    low, wide, size = 0, (1 << 32) - 1, 32
    for place, ink in around(rows):
        for step, answer in steps(ink):
            part = (wide >> 8) * odds[place * QUESTIONS + step]
            low, wide = (low + part, wide - part) if answer else (low, part)
            while wide < 1 << 24:
                low, wide, size = low << 8, wide << 8, size + 8
    # The fewest bytes that are right whatever comes behind them.
    for left in range(size - 8, -1, -8):
        start = -(-low >> left)
        if (start + 1) << left <= low + wide:
            return start.to_bytes((size - left) // 8, "big")


def letters(name, font, line, codes, step=None, exact=None):
    """`step` is for letters that are all equally wide. The others stand a
    little closer than Inter has them, as the letters of the app do."""
    up, down = font.getmetrics()
    base = round((line + up - down) / 2)
    glyphs = []
    for code in codes:
        # At a small size the font itself only knows whole points.
        wide = step or max(1, round(exact.getlength(chr(code)) / EXACT - 0.2))
        image = Image.new("L", (wide + 12, line))
        ImageDraw.Draw(image).text((BEFORE, base), chr(code), font=font, fill=255, anchor="ls")
        glyphs.append((code, wide, image))
    save(name, line, glyphs)


def inter(name, size, weight, line, codes=LETTERS):
    fonts = [ImageFont.truetype(sys.argv[1], size * times) for times in (1, EXACT)]
    for font in fonts:
        font.set_variation_by_axes([weight, 0])
    letters(name, fonts[0], line, codes, exact=fonts[1])


def plex(name, step):
    return ImageFont.truetype(str(Path(sys.argv[2]) / f"IBMPlexMono-{name}.ttf"), step / 0.6)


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
    small = image.resize((size, size), Image.LANCZOS)
    # Room before it, as for a letter.
    whole = Image.new("L", (size + BEFORE, size))
    whole.paste(small, (BEFORE, 0))
    return whole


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
    small = image.convert("L").resize((size[0] // 8, height), Image.LANCZOS)
    whole = Image.new("L", (small.width + BEFORE, height))
    whole.paste(small, (BEFORE, 0))
    return whole


inter("tiny.bin", 12, 500, 15)
inter("small.bin", 13, 500, 16)
inter("body.bin", 16, 500, 20)
inter("title.bin", 19, 650, 24)
inter("pad.bin", 28, 600, 34, DIGITS)
letters("mono.bin", plex("Medium", 8), 18, LETTERS, 8)
letters("large.bin", plex("Medium", 11), 24, LETTERS, 11)
letters("digits.bin", plex("SemiBold", 24), 48, DIGITS, 24)

app = Path(sys.argv[3])
drawings = dict(re.findall(r'^    ([A-Z]+) "([^"]+)"$', (app / "src" / "icon.rs").read_text(), re.M))
# These two are not in the app.
drawings["CARD"] = "M6 22h12a2 2 0 0 0 2-2V8l-6-6H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2zM8 7v4M12 7v4M16 10v1"
drawings["WIFIOFF"] = drawings["WIFI"] + "M4 3l17 18"
mark = (app / "data" / "logo.txt").read_text()


def signs(name, size, wanted, marks=()):
    all = [(FIRST + i, *drawing, 1.75) for i, drawing in enumerate(KEYS)]
    all += [(FIRST + len(KEYS) + i, drawings[n], "", 3 if n == "MORE" else 1.75) for i, n in enumerate(ICONS)]
    glyphs = [(code, size, icon(lines, fill, size, width)) for code, lines, fill, width in all if wanted(code)]
    save(name, size, [*glyphs, *marks])


names = {name: FIRST + len(KEYS) + i for i, name in enumerate(ICONS)}
signs("icons.bin", 20, lambda code: True, [(LOGO, 29, logo(mark, 20))])
large = "UNLOCK LOCK CLOCK CODE TERMINAL VM KEY SHIELD WIFI BLUETOOTH COPY CHECK TRASH EDIT FOLDER FILE EYE PASSWORD DISK SERVER SLIDERS CARD CHEVRON".split()
signs("large_icons.bin", 32, lambda code: code in (FIRST, FIRST + 1) or code in {names[n] for n in large}, [(LOGO, 87, logo(mark, 60))])
write()
print({name: hex(code) for name, code in names.items()})
