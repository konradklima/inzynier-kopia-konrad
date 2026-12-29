"""Embeds a TrueType font in a PDF. The fonts built into PDF readers have no Polish letters."""

from __future__ import annotations

import struct
import zlib
from collections.abc import Callable, Iterator
from functools import cache
from pathlib import Path

_FONTS = Path(__file__).parent / "fonts"


class Font:
    def __init__(self, name: str) -> None:
        self.name = name
        self._data = (_FONTS / f"{name}.ttf").read_bytes()
        table_count = struct.unpack_from(">H", self._data, 4)[0]
        records = (struct.unpack_from(">4s4xLL", self._data, 12 + 16 * i) for i in range(table_count))
        self._tables = {tag.decode(): offset for tag, offset, _ in records}
        self._units = self._read("head", 18, ">H")[0]
        self._box = self._read("head", 36, ">4h")
        self._ascent, self._descent = self._read("hhea", 4, ">2h")
        self._glyphs = dict(self._character_map())
        self._widths = self._glyph_widths()

    def _read(self, table: str, offset: int, layout: str) -> tuple[int, ...]:
        return struct.unpack_from(layout, self._data, self._tables[table] + offset)

    def _character_map(self) -> Iterator[tuple[int, int]]:
        """Unicode number -> glyph number, from the "format 4" table that every such font has."""
        count = self._read("cmap", 2, ">H")[0]
        encodings = [self._read("cmap", 4 + 8 * i, ">HHL") for i in range(count)]
        start = next(offset for platform, encoding, offset in encodings if (platform, encoding) == (3, 1))
        segments = self._read("cmap", start + 6, ">H")[0] // 2
        columns = [
            self._read("cmap", start + 14 + shift, f">{segments}H")
            for shift in (0, 2 + 2 * segments, 2 + 4 * segments, 2 + 6 * segments)
        ]
        range_offsets_at = start + 16 + 6 * segments
        for index, (last, first, delta, range_offset) in enumerate(zip(*columns, strict=True)):
            for code in range(first, min(last, 0xFFFE) + 1):
                glyph = code
                if range_offset:
                    glyph = self._read("cmap", range_offsets_at + 2 * index + range_offset + 2 * (code - first), ">H")[0]
                if glyph or not range_offset:
                    yield code, (glyph + delta) & 0xFFFF

    def _glyph_widths(self) -> list[int]:
        """In thousandths of the font size, as PDF wants them."""
        count = self._read("hhea", 34, ">H")[0]
        return [self._read("hmtx", 4 * i, ">H")[0] * 1000 // self._units for i in range(count)]

    def _glyph(self, character: str) -> int:
        return self._glyphs.get(ord(character)) or self._glyphs[ord("?")]

    def width(self, text: str, size: float) -> float:
        last = len(self._widths) - 1
        return sum(self._widths[min(self._glyph(character), last)] for character in text) * size / 1000

    def encode(self, text: str) -> str:
        return "<" + "".join(f"{self._glyph(character):04X}" for character in text) + ">"

    def wrap(self, text: str, size: float, width: float, max_lines: int) -> list[str]:
        """Breaks the text between words. Long addresses are broken anywhere."""
        lines, line = [], ""
        for word in text.split():
            candidate = f"{line} {word}".strip()
            if self.width(candidate, size) <= width:
                line = candidate
                continue
            if line:
                lines.append(line)
            while self.width(word, size) > width:
                cut = next(n for n in range(len(word), 0, -1) if self.width(word[:n], size) <= width)
                lines.append(word[:cut])
                word = word[cut:]
            line = word
        lines += [line] if line else []
        return lines if len(lines) <= max_lines else [*lines[: max_lines - 1], lines[max_lines - 1] + "…"]

    def add_to(self, add_object: Callable[[bytes], int]) -> int:
        """Adds the font to a document and returns the number of its object."""
        file = add_object(pdf_stream(self._data, f"/Length1 {len(self._data)}"))
        box = " ".join(str(value * 1000 // self._units) for value in self._box)
        ascent, descent = (value * 1000 // self._units for value in (self._ascent, self._descent))
        descriptor = add_object(
            f"<< /Type /FontDescriptor /FontName /{self.name} /Flags 32 /FontBBox [{box}] /ItalicAngle 0 "
            f"/Ascent {ascent} /Descent {descent} /CapHeight {ascent} /StemV 80 /FontFile2 {file} 0 R >>".encode()
        )
        glyphs = add_object(
            f"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{self.name} /CIDToGIDMap /Identity "
            f"/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> "
            f"/FontDescriptor {descriptor} 0 R /W [0 [{' '.join(map(str, self._widths))}]] >>".encode()
        )
        to_unicode = add_object(pdf_stream(self._unicode_map()))
        return add_object(
            f"<< /Type /Font /Subtype /Type0 /BaseFont /{self.name} /Encoding /Identity-H "
            f"/DescendantFonts [{glyphs} 0 R] /ToUnicode {to_unicode} 0 R >>".encode()
        )

    def _unicode_map(self) -> bytes:
        """Lets the reader search and copy the text."""
        # Some characters share a glyph, like "-" and the special hyphens. The basic one has the lowest number.
        codes = {glyph: code for code, glyph in sorted(self._glyphs.items(), reverse=True)}
        pairs = [f"<{glyph:04X}> <{code:04X}>" for glyph, code in codes.items()]
        blocks = [pairs[i : i + 100] for i in range(0, len(pairs), 100)]
        body = "\n".join(f"{len(block)} beginbfchar\n" + "\n".join(block) + "\nendbfchar" for block in blocks)
        return (
            "/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CMapName /Unicode def /CMapType 2 def\n"
            f"1 begincodespacerange <0000> <FFFF> endcodespacerange\n{body}\n"
            "endcmap CMapName currentdict /CMap defineresource pop end end"
        ).encode()


def pdf_stream(content: bytes, extra: str = "") -> bytes:
    packed = zlib.compress(content, level=9)
    return f"<< {extra} /Filter /FlateDecode /Length {len(packed)} >>\nstream\n".encode() + packed + b"\nendstream"


@cache
def load_font(name: str) -> Font:
    return Font(name)
