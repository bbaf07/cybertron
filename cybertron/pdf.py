"""Export PDF des rapports (doc. technique §7.4).

Deux entrées, toutes deux sans dépendance système (reportlab seulement) :

* ``markdown_to_pdf`` : rapport post-incident, rapports avant / après, tout fichier Markdown du projet ;
* ``table_to_pdf``    : journal d'audit (ou tout tableau) en paysage.

Le Markdown pris en charge est celui que produisent les rapports de CyberTron : titres, paragraphes,
listes, citations, tableaux, blocs de code, gras / italique / code en ligne. Les polices PDF standard
(Helvetica) ne couvrent que le latin-1 / cp1252 : les rares symboles hors de cette plage sont remplacés
par un équivalent lisible (→ devient ->, ✓ devient v) au lieu de produire des carrés.
"""

from __future__ import annotations

import io
import re
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (HRFlowable, KeepTogether, ListFlowable, ListItem, Paragraph, Preformatted,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

TEAL = colors.HexColor("#005157")
MINT = colors.HexColor("#5EC8C0")
PALE = colors.HexColor("#EAF6F5")
INK = colors.HexColor("#1E293B")
MUTED = colors.HexColor("#64748B")
LINE = colors.HexColor("#CBD5E1")

_SUBST = {"→": "->", "←": "<-", "≥": ">=", "≤": "<=", "≈": "~", "−": "-", "✓": "v", "✗": "x", "●": "*",
          "•": "-", "\u202f": " ", "\u2009": " ", "\u200b": "", "↑": "^", "↓": "v", "≠": "!="}


def pdf_safe(text) -> str:
    """Texte compatible avec les polices PDF standard (cp1252), sans caractère remplacé par un carré."""
    out = "" if text is None else str(text)
    for src, dst in _SUBST.items():
        out = out.replace(src, dst)
    return out.encode("cp1252", "replace").decode("cp1252")


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13.5,
                          textColor=INK, alignment=TA_LEFT, spaceAfter=5)
    return {
        "body": body,
        "h1": ParagraphStyle("h1", parent=body, fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=TEAL,
                             spaceBefore=2, spaceAfter=10),
        "h2": ParagraphStyle("h2", parent=body, fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=TEAL,
                             spaceBefore=12, spaceAfter=5),
        "h3": ParagraphStyle("h3", parent=body, fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=INK,
                             spaceBefore=8, spaceAfter=3),
        "quote": ParagraphStyle("quote", parent=body, leftIndent=10, textColor=colors.HexColor("#334155"),
                                borderPadding=(4, 4, 4, 8), backColor=PALE, spaceBefore=3, spaceAfter=8),
        "cell": ParagraphStyle("cell", parent=body, fontSize=8, leading=10.5, spaceAfter=0),
        "cellh": ParagraphStyle("cellh", parent=body, fontName="Helvetica-Bold", fontSize=8, leading=10.5,
                                textColor=colors.white, spaceAfter=0),
        "code": ParagraphStyle("code", parent=body, fontName="Courier", fontSize=8, leading=10, backColor=PALE,
                               borderPadding=4, spaceAfter=8),
    }


_CODE = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\*\*(.+?)\*\*")
_ITAL = re.compile(r"(?<![\w*])[*_]([^*_\s][^*_]*?)[*_](?![\w*])")
_LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")


def inline(text: str) -> str:
    """Markdown en ligne vers le mini-HTML de reportlab (texte échappé d'abord)."""
    t = escape(pdf_safe(text))
    codes: list[str] = []

    def keep(m):                         # le code en ligne est protégé du gras et de l'italique
        codes.append(m.group(1))
        return f"\x00{len(codes) - 1}\x00"

    t = _CODE.sub(keep, t)
    t = _LINK.sub(lambda m: m.group(1), t)
    t = _BOLD.sub(r"<b>\1</b>", t)
    t = _ITAL.sub(r"<i>\1</i>", t)
    return re.sub(r"\x00(\d+)\x00", lambda m: f'<font face="Courier">{codes[int(m.group(1))]}</font>', t)


def _split_row(line: str) -> list[str]:
    cells = line.strip().strip("|").split("|")
    return [c.strip().replace("\\|", "|") for c in cells]


def _is_separator(line: str) -> bool:
    return bool(re.match(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$", line))


def _table(rows: list[list[str]], st: dict, width: float, header: bool = True) -> Table:
    ncols = max(len(r) for r in rows)
    rows = [r + [""] * (ncols - len(r)) for r in rows]
    # largeurs proportionnelles au contenu, bornées pour qu'aucune colonne n'écrase les autres
    weights = [min(40, max(6, max(len(c) for c in col))) for col in zip(*rows)]
    total = sum(weights)
    widths = [width * w / total for w in weights]
    data = [[Paragraph(inline(c), st["cellh"] if header and n == 0 else st["cell"]) for c in r]
            for n, r in enumerate(rows)]
    table = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.4, LINE),
             ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
             ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), TEAL)]
        style += [("BACKGROUND", (0, n), (-1, n), PALE) for n in range(2, len(rows), 2)]
    table.setStyle(TableStyle(style))
    return table


def markdown_flowables(md: str, width: float) -> list:
    st = _styles()
    out: list = []
    lines = md.splitlines()
    i = 0
    para: list[str] = []

    def flush():
        if para:
            out.append(Paragraph(inline(" ".join(s.strip() for s in para)), st["body"]))
            para.clear()

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("```"):                                   # bloc de code
            flush()
            block = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                block.append(pdf_safe(lines[i]))
                i += 1
            out.append(Preformatted("\n".join(block), st["code"]))
        elif not stripped:
            flush()
        elif re.match(r"^#{1,4}\s", stripped):                           # titre
            flush()
            level = min(3, len(stripped) - len(stripped.lstrip("#")))
            out.append(Paragraph(inline(stripped.lstrip("#").strip()), st[f"h{level}"]))
        elif re.match(r"^(-{3,}|\*{3,}|_{3,})$", stripped):              # filet
            flush()
            out.append(HRFlowable(width="100%", color=LINE, spaceBefore=4, spaceAfter=6))
        elif stripped.startswith("|"):                                   # tableau
            flush()
            block = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                block.append(lines[i])
                i += 1
            i -= 1
            rows = [_split_row(r) for r in block if not _is_separator(r)]
            if rows:
                out += [_table(rows, st, width), Spacer(1, 6)]
        elif stripped.startswith(">"):                                   # citation
            flush()
            quote = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip().lstrip(">").strip())
                i += 1
            i -= 1
            out.append(Paragraph(inline(" ".join(quote)), st["quote"]))
        elif re.match(r"^([-*+]|\d+[.)])\s+", stripped):                 # liste
            flush()
            ordered = bool(re.match(r"^\d+[.)]\s", stripped))
            items = []
            while i < len(lines) and re.match(r"^\s*([-*+]|\d+[.)])\s+", lines[i]):
                items.append(re.sub(r"^\s*([-*+]|\d+[.)])\s+", "", lines[i]))
                i += 1
            i -= 1
            out.append(ListFlowable([ListItem(Paragraph(inline(t), st["body"]), leftIndent=14) for t in items],
                                    bulletType="1" if ordered else "bullet", start=None if ordered else "•",
                                    leftIndent=14, bulletFontSize=8))
        else:
            para.append(line)
        i += 1
    flush()
    return out


def _decorate(title: str, landscape_mode: bool):
    stamp = datetime.now().strftime("%d/%m/%Y %H:%M")

    def draw(canvas, doc):
        w, h = doc.pagesize
        canvas.saveState()
        canvas.setFillColor(TEAL)
        canvas.rect(0, h - 11 * mm, w, 11 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 9.5)
        canvas.drawString(15 * mm, h - 7.2 * mm, "CyberTron")
        canvas.setFont("Helvetica", 8.5)
        canvas.drawRightString(w - 15 * mm, h - 7.2 * mm, pdf_safe(title)[:90])
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(15 * mm, 8 * mm, f"Laboratoire uniquement - genere le {stamp}")
        canvas.drawRightString(w - 15 * mm, 8 * mm, f"Page {doc.page}")
        canvas.restoreState()

    return draw


def _build(story: list, title: str, size) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=size, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=20 * mm,
                            bottomMargin=16 * mm, title=pdf_safe(title), author="CyberTron",
                            subject="Supervision SOC (laboratoire)")
    draw = _decorate(title, size[0] > size[1])
    doc.build(story, onFirstPage=draw, onLaterPages=draw)
    return buf.getvalue()


def markdown_to_pdf(md: str, title: str = "Rapport") -> bytes:
    """Convertit un rapport Markdown en PDF A4 portrait."""
    size = A4
    story = markdown_flowables(md, size[0] - 30 * mm)
    if not story:
        story = [Paragraph("Rapport vide.", _styles()["body"])]
    return _build(story, title, size)


def table_to_pdf(title: str, columns: list[str], rows: list[list], intro: str | None = None) -> bytes:
    """Tableau en paysage (journal d'audit, par exemple) ; l'en-tête est répété à chaque page."""
    size = landscape(A4)
    st = _styles()
    story: list = [Paragraph(inline(title), st["h1"])]
    if intro:
        story.append(Paragraph(inline(intro), st["body"]))
    story.append(Spacer(1, 4))
    if rows:
        story.append(_table([columns] + [[("" if v is None else str(v)) for v in r] for r in rows], st,
                            size[0] - 30 * mm))
    else:
        story.append(Paragraph("Aucune entrée.", st["body"]))
    return _build(story, title, size)


__all__ = ["markdown_to_pdf", "table_to_pdf", "pdf_safe", "KeepTogether"]
