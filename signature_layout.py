"""Geometrie în puncte vizuale și aspect vectorial pentru câmpuri de semnătură."""
import math
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

import fitz
from PIL import Image, ImageOps
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.reader import PdfFileReader


@dataclass(frozen=True)
class Viewport:
    offset: tuple
    pixels: tuple
    points: tuple  # dimensiuni după rotirea vizualizării
    rotation: int = 0

    @staticmethod
    def _rotate(coords, width, height, angle):
        # Coordonatele PDF vizuale rămân independente de rotația ferestrei.
        def point(x, y):
            if angle == 90:
                return height-y, x
            if angle == 180:
                return width-x, height-y
            if angle == 270:
                return y, width-x
            return x, y

        x, y = point(*coords[:2])
        if len(coords) == 2:
            return x, y
        u, v = point(*coords[2:])
        return min(x,u), min(y,v), max(x,u), max(y,v)

    def to_screen(self, box):
        source = self.points[::-1] if self.rotation % 180 else self.points
        rotated = self._rotate(tuple(box), *source, self.rotation)
        return tuple(self.offset[i % 2] + v * self.pixels[i % 2] / self.points[i % 2]
                     for i, v in enumerate(rotated))

    def selection(self, start, end):
        rect = fitz.Rect(*start, *end).normalize()
        x, y = self.offset
        w, h = self.pixels
        if rect.is_empty or not fitz.Rect(x, y, x + w, y + h).contains(rect):
            raise ValueError("Desenați un chenar complet în interiorul foii.")
        rotated = tuple((v - self.offset[i % 2]) * self.points[i % 2] / self.pixels[i % 2]
                        for i, v in enumerate(rect))
        return self._rotate(rotated, *self.points, -self.rotation % 360)


def to_pdf(page, rect):
    """Coordonate vizuale -> /Rect. CropBox folosește axa Y de sus în jos."""
    doc, x, visited = page.parent, page.xref, set()
    while x not in visited:
        visited.add(x)
        kind, angle = doc.xref_get_key(x, "Rotate")
        if kind != "null":
            if kind != "int" or int(angle) % 90 or int(angle) % 360 != page.rotation:
                raise ValueError("Rotație PDF ambiguă.")
            break
        kind, parent = doc.xref_get_key(x, "Parent")
        if kind == "null":
            break
        x = int(parent.split()[0])
    else:
        raise ValueError("Structură de pagini circulară.")
    visible = page.rect
    if not all(map(math.isfinite, rect)) or rect.is_empty or not visible.contains(rect):
        raise ValueError("Chenar în afara zonei vizibile sau gol.")
    media, crop = page.mediabox, page.cropbox
    area = fitz.Rect(crop.x0, media.y1 - crop.y1, crop.x1, media.y1 - crop.y0) & media
    if area.is_empty:
        raise ValueError("Decupajul nu intersectează foaia.")

    def point(x, y):
        u, v = (x - visible.x0) / visible.width, (y - visible.y0) / visible.height
        a, b = {0: (u, 1-v), 90: (v, u), 180: (1-u, v), 270: (1-v, 1-u)}[page.rotation]
        return area.x0 + a * area.width, area.y0 + b * area.height

    return fitz.Rect(*point(*rect.tl), *point(*rect.br)).normalize()


def visual_rect(page, raw):
    """Verificare inversă independentă, prin transformarea nativă a motorului."""
    transform = fitz.mupdf.FzMatrix()
    fitz.mupdf.pdf_page_transform(fitz._as_pdf_page(page), fitz.mupdf.FzRect(), transform)
    return fitz.Rect(raw) * fitz.Matrix(transform)


def widget_box(page, widget):
    kind, raw = page.parent.xref_get_key(widget.xref, "Rect")
    if kind != "array":
        raise ValueError("Câmp PDF cu dreptunghi necunoscut.")
    return visual_rect(page, [float(v) for v in raw[1:-1].split()])


def _color(value):
    rgb = bytes.fromhex(value.lstrip("#"))
    if len(rgb) != 3:
        raise ValueError("Culoare invalidă.")
    return tuple(c / 255 for c in rgb)


def _lines(settings, name, when):
    values = (("cn", "cn", name), ("date", "date", when.strftime("%Y-%m-%d %H:%M:%S")),
              ("reason", "reason", settings["reason"]), ("location", "loc", settings["location"]),
              ("contact", "contact", settings["contact"]))
    return [f"{settings['lbl_' + prefix].strip()} {value}".strip()
            for field, prefix, value in values if settings["display_" + field] and value.strip()]


def _wrap(font, lines, width, size):
    result = []
    for line in lines:
        current = ""
        for word in line.split():
            if any(not font.has_glyph(ord(c)) for c in word):
                raise ValueError("Textul conține caractere indisponibile în fontul PDF.")
            attempt = (current + " " + word).strip()
            if font.text_length(attempt, fontsize=size) <= width:
                current = attempt
            else:
                if not current or font.text_length(word, fontsize=size) > width:
                    return None
                result.append(current)
                current = word
        if current:
            result.append(current)
    return result


def stamp_pdf(width, height, settings, name, when):
    """O singură machetă pentru previzualizare și /AP. Numai sigla este bitmap."""
    size, border = int(settings["fontsize"]), int(settings["border"])
    if not 4 <= size <= 36 or not 0 <= border <= 5:
        raise ValueError("Fontul trebuie să fie între 4 și 36 pt, conturul între 0 și 5 pt.")
    pad = border + 2
    if min(width, height) <= 2 * pad + 2:
        raise ValueError("Chenar prea mic.")
    fg, bg = _color(settings["outline_color"]), _color(settings["bg_color"])
    lines = _lines(settings, name, when)
    if not lines and not settings["use_image"]:
        raise ValueError("Activați textul sau sigla semnăturii.")
    if lines and fg == bg:
        raise ValueError("Textul are aceeași culoare ca fundalul.")
    with fitz.open() as doc:
        page = doc.new_page(width=width, height=height)
        page.draw_rect(page.rect, color=None, fill=bg)
        if border:
            b = border / 2
            page.draw_rect(fitz.Rect(b, b, width-b, height-b), color=fg, width=border)
        left = pad
        if settings["use_image"]:
            right = width / 2 - 1 if lines else width - pad
            if right - pad < 2:
                raise ValueError("Chenar prea îngust pentru siglă.")
            try:
                with Image.open(Path(settings["image_path"])) as source:
                    image = ImageOps.exif_transpose(source).convert("RGBA")
                    if not image.getbbox():
                        raise ValueError("Imagine transparentă")
                    buf = BytesIO()
                    image.save(buf, format="PNG")
                page.insert_image(fitz.Rect(pad, pad, right, height-pad), stream=buf.getvalue())
            except Exception as exc:
                raise ValueError("Siglă absentă sau ilizibilă. Alegeți o imagine în Setări sau dezactivați sigla.") from exc
            left = width / 2 + 1
        if lines:
            font = fitz.Font("helv")
            page.insert_font(fontname="StampFont", fontbuffer=font.buffer)
            available = width - pad - left
            spacing = max(float(settings["linespacing"]), 1.2)
            auto = settings.get("auto_font", True)
            # Căutare binară în zecimi de punct. La mărirea fontului,
            # numărul de rânduri necesare poate doar să crească.
            low, high = (40, 360) if auto else (size * 10, size * 10)
            best = None
            while low <= high:
                mid = (low + high) // 2
                candidate = mid / 10
                rows = _wrap(font, lines, available, candidate)
                if rows:
                    used = candidate * (font.ascender - font.descender + (len(rows)-1)*spacing)
                    if used <= height - 2*pad:
                        best = candidate, rows, used
                        low = mid + 1
                        continue
                high = mid - 1
            if best is None:
                if auto:
                    raise ValueError("Textul nu încape nici la 4 pt. Măriți chenarul sau reduceți textul.")
                raise ValueError("Textul nu încape. Măriți chenarul sau activați dimensionarea automată.")
            size, rows, used = best
            step = size * spacing
            y = ((height - used) / 2 if auto else pad) + size * font.ascender
            align = {"left": 0, "center": .5, "right": 1}[settings["textalign"]]
            for row in rows:
                x = left + align * (available - font.text_length(row, fontsize=size))
                page.insert_text((x, y), row, fontsize=size, fontname="StampFont", color=fg)
                y += step
            doc.subset_fonts()
        return doc.tobytes(garbage=4, deflate=True)


def render(page, rect, max_width=640, max_height=240, rotation=0):
    scale = min(max_width / rect.width, max_height / rect.height, 5)
    pix = page.get_pixmap(matrix=fitz.Matrix(scale, scale).prerotate(rotation), clip=rect)
    return Image.frombytes("RGB", (pix.width, pix.height), pix.samples)


@dataclass(frozen=True)
class VectorStyle:
    """pyHanko redimensionează /BBox transformat la /Rect, inclusiv pentru UserUnit."""
    pdf: bytes
    angle: int

    def create_stamp(self, writer, box, text_params):
        ref = writer.import_page_as_xobject(PdfFileReader(BytesIO(self.pdf)))
        form = ref.get_object()
        _, _, w, h = map(float, form["/BBox"])
        matrix = {0: (1, 0, 0, 1, 0, 0), 90: (0, 1, -1, 0, h, 0),
                  180: (-1, 0, 0, -1, w, h), 270: (0, -1, 1, 0, 0, w)}[self.angle]
        form["/Matrix"] = generic.ArrayObject(generic.FloatObject(v) for v in matrix)

        class Appearance:
            def apply_appearance(self, annot):
                annot["/AP"] = generic.DictionaryObject({generic.pdf_name("/N"): ref})

        return Appearance()
