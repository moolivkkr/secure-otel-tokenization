#!/usr/bin/env python3
"""PPTX from the output of export-deck.js: each slide is a picture, with its title, working links and speaker notes.

    export-deck.py <picture dir> <out.pptx>      needs python-pptx

For slides whose text can be edited in PowerPoint, use Share > Export in the published deck.
"""
import json
import os
import sys

from pptx import Presentation
from pptx.util import Emu

PX = 6350  # 1920 px = 12,192,000 EMU, the width of a 16:9 slide

folder, out = sys.argv[1:3]
with open(os.path.join(folder, "slides.json"), encoding="utf-8") as f:
    deck = json.load(f)
p = Presentation()
p.slide_width, p.slide_height = Emu(1920 * PX), Emu(1080 * PX)
p.core_properties.title, p.core_properties.author = deck["title"], "Kishore Mooli"
for s in deck["slides"]:
    slide = p.slides.add_slide(p.slide_layouts[5])  # title only: the title is for the outline and screen readers
    slide.shapes.title.text = s["title"]
    slide.shapes.title.left, slide.shapes.title.top, slide.shapes.title.width, slide.shapes.title.height = (Emu(v * PX) for v in (128, 150, 1664, 160))
    pic = slide.shapes.add_picture(os.path.join(folder, s["id"] + ".png"), 0, 0, p.slide_width, p.slide_height)
    pic._element.nvPicPr.cNvPr.set("descr", f"Slide: {s['title']}")
    for a in s["links"]:
        box = slide.shapes.add_shape(1, *(Emu(round(v * PX)) for v in (a["x"] - 6, a["y"] - 4, a["w"] + 12, a["h"] + 8)))
        box.fill.background()
        box.line.fill.background()
        box.name = a["text"]
        box.click_action.hyperlink.address = a["href"]
    slide.notes_slide.notes_text_frame.text = s["notes"]
p.save(out)
print(f"{len(deck['slides'])} slides, {sum(len(s['links']) for s in deck['slides'])} links -> {out}")
