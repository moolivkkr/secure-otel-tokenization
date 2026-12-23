#!/usr/bin/env python3
"""PPTX from the output of export-deck.js, with text, boxes, tables, lines and arrows as native PowerPoint objects.

    export-deck.py <work dir> <out.pptx>      needs python-pptx

Only the small icons are pictures. Links and speaker notes are kept. The deck uses IBM Plex Sans and JetBrains Mono: on a
computer without them PowerPoint substitutes a font, and long lines can wrap differently.
"""
import json
import os
import re
import sys

from lxml import etree
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.dml import MSO_LINE
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, MSO_AUTO_SIZE, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Pt

PX = 6350  # 1920 px = 12,192,000 EMU, the width of a 16:9 slide; so 1 px is half a point
LINK = "1F5F94"
ALIGN = {"right": PP_ALIGN.RIGHT, "end": PP_ALIGN.RIGHT, "center": PP_ALIGN.CENTER}
ANCHOR = {"top": MSO_ANCHOR.TOP, "bottom": MSO_ANCHOR.BOTTOM}


def emu(v):
    return Emu(round(v * PX))


def rgb(css):
    return RGBColor(*(int(float(v)) for v in re.findall(r"[\d.]+", css)[:3]))


def sub(parent, tag, **attrs):
    e = etree.SubElement(parent, qn(tag))
    for k, v in attrs.items():
        e.set(k, str(v))
    return e


def write(frame, runs, size, line_height, align):
    """Fills a text frame; a line break in a run starts a new paragraph."""
    paragraphs = [[]]
    for r in runs:
        for i, part in enumerate(r["text"].split("\n")):
            if i:
                paragraphs.append([])
            if part:
                paragraphs[-1].append((part, r))
    for i, parts in enumerate(paragraphs):
        p = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
        p.alignment = ALIGN.get(align, PP_ALIGN.LEFT)
        p.line_spacing = Pt(round(line_height / 2, 1))
        for text, r in parts:
            run = p.add_run()
            run.text = text.upper() if r["upper"] else text
            f = run.font
            f.size, f.bold, f.italic, f.name = Pt(r["size"] / 2), r["bold"], r["italic"], r["font"]
            f.color.rgb = rgb(r["color"])
            pr = run._r.get_or_add_rPr()
            pr.set("lang", "en-US")
            if r["spacing"]:
                pr.set("spc", str(round(r["spacing"] * 50)))
            if r.get("mark"):  # must follow the fill and come before the font
                mark = etree.Element(qn("a:highlight"))
                sub(mark, "a:srgbClr", val=str(rgb(r["mark"])))
                pr.find(qn("a:solidFill")).addnext(mark)
            for tag in ("a:cs", "a:ea"):  # each goes right after a:latin, so this gives latin, ea, cs
                pr.find(qn("a:latin")).addnext(etree.Element(qn(tag), typeface=r["font"]))
            if r.get("href"):
                run.hyperlink.address = r["href"]
        if not parts:
            sub(p._p, "a:endParaRPr", lang="en-US", sz=round(size * 50))


def plain(s):
    """Drops the theme's style: its shadow and blue outline."""
    style = s._element.find(qn("p:style"))
    if style is not None:
        s._element.remove(style)


def shape(slide, kind, x, y, w, h, fill, name, line=None):
    s = slide.shapes.add_shape(kind, emu(x), emu(y), emu(w), emu(h))
    s.name = name
    plain(s)
    if fill:
        s.fill.solid()
        s.fill.fore_color.rgb = rgb(fill)
    else:
        s.fill.background()
    if line:
        s.line.width, s.line.color.rgb = emu(line["w"]), rgb(line["color"])
    else:
        s.line.fill.background()
    return s


def box(slide, i, n):
    x, y, w, h = i["x"], i["y"], i["w"], i["h"]
    accent, line, r = i["accent"], i["line"], i["radius"]

    def one(x, y, w, h, fill, name, line=None, r=r):
        if r < 1 or i["square"]:
            return shape(slide, MSO_SHAPE.RECTANGLE, x, y, w, h, fill, name, line)
        s = shape(slide, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h, fill, name, line)
        s.adjustments[0] = min(0.5, r / min(w, h))
        return s

    if line:  # a CSS border lies inside the box, a PowerPoint outline is centred on its edge
        d = line["w"] / 2
        x, y, w, h = x + d, y + d, w - 2 * d, h - 2 * d
    if accent and i["fill"]:  # a coloured edge: a strip with the same corners, showing from under the box
        a = accent["w"]
        side = accent["side"]
        deep = min(a + 2 * r + 4, h if side in ("Top", "Bottom") else w)
        across = side in ("Top", "Bottom")
        one(x + (w - deep if side == "Right" else 0), y + (h - deep if side == "Bottom" else 0), w if across else deep, deep if across else h, accent["color"], f"Edge {n}")
        one(x + a * (side == "Left"), y + a * (side == "Top"), w - a * (side in ("Left", "Right")), h - a * (side in ("Top", "Bottom")), i["fill"], f"Box {n}", line, r=max(0, r - 6))
    elif accent:
        a = accent["w"]
        side = accent["side"]
        shape(slide, MSO_SHAPE.RECTANGLE, x + (w - a if side == "Right" else 0), y + (h - a if side == "Bottom" else 0), a if side in ("Left", "Right") else w, a if side in ("Top", "Bottom") else h, accent["color"], f"Rule {n}")
    else:
        one(x, y, w, h, i["fill"], f"Box {n}", line)


def text(slide, i, n, titled):
    x, w = i["x"], i["w"]
    wrap = i["title"] or (i["lines"] > 1 and not i["fixed"])
    if not wrap and i["align"] != "center":  # room for a slightly wider font, so one line stays one line
        room = min(0.12 * w + 12, 160)
        x, w = x - (room if i["align"] in ("right", "end") else 0), w + room
    if i["bullet"]:
        x, w = x - 36, w + 36
    if i["title"] and not titled:
        s = slide.shapes.title
        s.left, s.top, s.width, s.height = emu(x), emu(i["y"]), emu(w), emu(i["h"])
    else:
        s = slide.shapes.add_textbox(emu(x), emu(i["y"]), emu(w), emu(i["h"]))
        s.name = f"Text {n}"
    f = s.text_frame
    f.margin_left = f.margin_right = f.margin_top = f.margin_bottom = 0
    f.vertical_anchor = MSO_ANCHOR.TOP
    f.auto_size = MSO_AUTO_SIZE.NONE
    f.word_wrap = wrap
    write(f, i["runs"], i["size"], i["lineHeight"], i["align"])
    if i["bullet"]:
        pr = f.paragraphs[0]._p.get_or_add_pPr()
        pr.set("marL", str(emu(36)))
        pr.set("indent", str(-emu(28)))
        sub(pr, "a:buFont", typeface="Arial")
        sub(pr, "a:buChar", char="•")


def edge(tc_pr, tag, line):
    e = sub(tc_pr, tag, w=round(line["w"] * PX) if line else 0)
    if line:
        sub(sub(e, "a:solidFill"), "a:srgbClr", val=str(rgb(line["color"])))
    else:
        sub(e, "a:noFill")


def table(slide, i, n):
    rows = i["rows"]
    widths = [c["w"] for c in rows[0]["cells"]]
    if any(c["span"] != 1 for r in rows for c in r["cells"]):
        sys.exit("merged table cells are not supported")
    s = slide.shapes.add_table(len(rows), len(widths), emu(i["x"]), emu(i["y"]), emu(i["w"]), emu(i["h"]))
    s.name = f"Table {n}"
    t = s.table
    pr = t._tbl.tblPr
    for k in list(pr.attrib):
        del pr.attrib[k]
    pr.set("firstRow", "1")
    pr.find(qn("a:tableStyleId")).text = "{2D5ABB26-0587-4C30-8999-92F81FD0307C}"  # "No Style, No Grid"
    for c, w in enumerate(widths):
        t.columns[c].width = emu(w)
    for r, row in enumerate(rows):
        t.rows[r].height = emu(row["h"])
        for c, d in enumerate(row["cells"]):
            cell = t.cell(r, c)
            cell.margin_left, cell.margin_top, cell.margin_right, cell.margin_bottom = (emu(v) for v in d["pad"])
            cell.vertical_anchor = ANCHOR.get(d["valign"], MSO_ANCHOR.MIDDLE)
            write(cell.text_frame, d["runs"] or [], d["size"], d["lineHeight"], d["align"])
            tc = cell._tc.get_or_add_tcPr()
            below = rows[r + 1]["cells"][c]["top"] if r + 1 < len(rows) else None
            edge(tc, "a:lnL", d["accent"])
            edge(tc, "a:lnR", None)
            edge(tc, "a:lnT", d["top"])
            edge(tc, "a:lnB", below)
            if d["fill"]:
                sub(sub(tc, "a:solidFill"), "a:srgbClr", val=str(rgb(d["fill"])))
            else:
                sub(tc, "a:noFill")


def line(slide, i, n):
    pts = [(round(x * PX), round(y * PX)) for x, y in i["points"]]
    if len(pts) == 2:
        s = slide.shapes.add_connector(1, *(Emu(v) for p in pts for v in p))
    else:
        b = slide.shapes.build_freeform(*pts[0], scale=1.0)
        b.add_line_segments(pts[1:], close=False)
        s = b.convert_to_shape()
        s.fill.background()
    plain(s)
    s.name = i.get("name") or f"Line {n}"
    s.line.width, s.line.color.rgb = emu(i["width"]), rgb(i["color"])
    if i.get("dashed"):
        s.line.dash_style = MSO_LINE.DASH
    ln = s.line._get_or_add_ln()
    if len(pts) > 2:
        sub(ln, "a:round")
    if i.get("head"):
        sub(ln, "a:tailEnd", type="triangle", w="med", len="med")


def main():
    folder, out = sys.argv[1:3]
    with open(os.path.join(folder, "slides.json"), encoding="utf-8") as f:
        deck = json.load(f)
    p = Presentation()
    p.slide_width, p.slide_height = Emu(1920 * PX), Emu(1080 * PX)
    p.core_properties.title, p.core_properties.author = deck["title"], "Kishore Mooli"
    theme = next(r.target_part for r in p.slide_master.part.rels.values() if r.reltype.endswith("/theme"))
    xml = etree.fromstring(theme.blob)
    for tag in ("a:hlink", "a:folHlink"):
        for c in xml.iter(qn(tag)):
            c[0].tag = qn("a:srgbClr")
            c[0].attrib.clear()
            c[0].set("val", LINK)
    for tag in ("a:majorFont", "a:minorFont"):
        for c in xml.iter(qn(tag)):
            c.find(qn("a:latin")).set("typeface", "IBM Plex Sans")
    theme._blob = etree.tostring(xml, xml_declaration=True, encoding="UTF-8", standalone=True)
    links = 0
    for s in deck["slides"]:
        slide = p.slides.add_slide(p.slide_layouts[5])  # title only
        slide.background.fill.solid()
        slide.background.fill.fore_color.rgb = rgb(s["background"])
        titled = False
        for n, i in enumerate(s["items"], 1):
            if i["type"] == "box":
                box(slide, i, n)
            elif i["type"] == "text":
                text(slide, i, n, titled)
                titled = titled or i["title"]
            elif i["type"] == "table":
                table(slide, i, n)
            elif i["type"] == "line":
                line(slide, i, n)
            elif i["type"] == "head":
                h = shape(slide, MSO_SHAPE.ISOSCELES_TRIANGLE, i["x"] + (i["w"] - i["h"]) / 2, i["y"] + (i["h"] - i["w"]) / 2, i["h"], i["w"], i["color"], f"Arrow head {n}")
                h.rotation = 270 if i["left"] else 90
            elif i["type"] == "icon":
                pic = slide.shapes.add_picture(os.path.join(folder, i["file"]), emu(i["x"]), emu(i["y"]), emu(i["w"]), emu(i["h"]))
                pic._element.nvPicPr.cNvPr.set("descr", i["name"])
        if not titled:
            sys.exit(f"slide {s['id']} has no title")
        slide.notes_slide.notes_text_frame.text = s["notes"]
        links += sum(1 for r in slide.part.rels.values() if r.reltype.endswith("/hyperlink"))
    p.save(out)
    print(f"{len(deck['slides'])} slides, {links} links -> {out}")


main()
