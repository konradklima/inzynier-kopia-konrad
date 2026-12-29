"""Draws text, lines and boxes on A4 pages and puts them together into a PDF file."""

from __future__ import annotations

from bezpieczna_strona.pdf_font import Font, load_font, pdf_stream

Color = tuple[float, float, float]

WIDTH, HEIGHT = 595.0, 842.0
MARGIN = 44.0
CONTENT_WIDTH = WIDTH - 2 * MARGIN
_TOP, _BOTTOM = 796.0, 58.0

INK: Color = (0.06, 0.09, 0.16)
MUTED: Color = (0.35, 0.42, 0.52)
LINE: Color = (0.86, 0.89, 0.93)


def _color(color: Color) -> str:
    return " ".join(f"{part:.3f}" for part in color)


class Document:
    """`y` is the place for the next element. It goes down the page, as in PDF 0 is the bottom."""

    def __init__(self, title: str, footer: str) -> None:
        self.regular: Font = load_font("RaportSans-Regular")
        self.bold: Font = load_font("RaportSans-Bold")
        self._title = title
        self._footer = footer
        self._pages: list[list[str]] = [[]]
        self.y = _TOP

    def new_page(self) -> None:
        self._pages.append([])
        self.text(MARGIN, 814, self._title, size=8.5, color=MUTED)
        self.line(806)
        self.y = 786.0

    def make_room(self, height: float) -> None:
        if self.y - height < _BOTTOM:
            self.new_page()

    def box(self, x: float, y: float, width: float, height: float, *, fill: Color, stroke: Color | None = None) -> None:
        shape = f"{x:.1f} {y:.1f} {width:.1f} {height:.1f} re"
        border = f"{_color(stroke)} RG 0.8 w " if stroke else ""
        self._pages[-1].append(f"q {_color(fill)} rg {border}{shape} {'B' if stroke else 'f'} Q")

    def line(self, y: float, *, color: Color = LINE, thickness: float = 0.7) -> None:
        self._pages[-1].append(
            f"q {_color(color)} RG {thickness} w {MARGIN} {y:.1f} m {WIDTH - MARGIN} {y:.1f} l S Q"
        )

    def text(
        self, x: float, y: float, value: str, *, size: float = 10, bold: bool = False, color: Color = INK, page: int = -1
    ) -> None:
        name, font = ("F2", self.bold) if bold else ("F1", self.regular)
        self._pages[page].append(
            f"BT /{name} {size} Tf {_color(color)} rg {x:.1f} {y:.1f} Td {font.encode(value)} Tj ET"
        )

    def finish(self, attachment: bytes) -> bytes:
        """`attachment` travels in the file, but readers do not show it."""
        for number in range(len(self._pages)):
            label = f"Strona {number + 1} z {len(self._pages)}"
            self.text(MARGIN, 28, self._footer, size=8.5, color=MUTED, page=number)
            self.text(WIDTH - MARGIN - self.regular.width(label, 8.5), 28, label, size=8.5, color=MUTED, page=number)
        return self._assemble(attachment)

    def _assemble(self, attachment: bytes) -> bytes:
        objects = [b"", b""]  # the catalog and the list of pages, known only at the end

        def add(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        fonts = f"<< /F1 {self.regular.add_to(add)} 0 R /F2 {self.bold.add_to(add)} 0 R >>"
        data = add(pdf_stream(attachment, "/Type /BezpiecznaStronaScanData"))
        pages = []
        for commands in self._pages:
            content = add(pdf_stream("\n".join(commands).encode()))
            pages.append(add(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {WIDTH:.0f} {HEIGHT:.0f}] "
                f"/Resources << /Font {fonts} >> /Contents {content} 0 R >>".encode()
            ))
        title = (b"\xfe\xff" + self._title.encode("utf-16-be")).hex()
        info = add(f"<< /Title <{title}> /Producer (Bezpieczna Strona) >>".encode())
        objects[0] = f"<< /Type /Catalog /Pages 2 0 R /Lang (pl) /BezpiecznaStronaScanData {data} 0 R >>".encode()
        objects[1] = f"<< /Type /Pages /Kids [{' '.join(f'{page} 0 R' for page in pages)}] /Count {len(pages)} >>".encode()

        file = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for number, body in enumerate(objects, start=1):
            offsets.append(len(file))
            file += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
        table = "".join(f"{offset:010d} 00000 n \n" for offset in offsets)
        trailer = f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info {info} 0 R >>\nstartxref\n{len(file)}\n%%EOF\n"
        file += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n{table}{trailer}".encode()
        return bytes(file)
