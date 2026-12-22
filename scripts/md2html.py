#!/usr/bin/env python3
"""Minimal Markdown to HTML for the generated reports (headings, paragraphs, lists, pipe tables,
inline code, bold, links). Usage: md2html.py in.md out.html "Title" """
import html
import re
import sys


def inline(t):
    t = html.escape(t, quote=False)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", t)
    t = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', t)
    return t


def convert(md):
    out, lines, i = [], md.splitlines(), 0
    while i < len(lines):
        l = lines[i]
        if not l.strip():
            i += 1
            continue
        m = re.match(r"(#{1,4}) (.*)", l)
        if m:
            n = len(m.group(1))
            out.append(f"<h{n}>{inline(m.group(2))}</h{n}>")
            i += 1
            continue
        if l.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            out.append("<table><thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in rows[0]) + "</tr></thead><tbody>")
            for r in rows[2:]:
                out.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>")
            out.append("</tbody></table>")
            continue
        if re.match(r"[-*] ", l):
            out.append("<ul>")
            while i < len(lines) and re.match(r"[-*] ", lines[i]):
                out.append(f"<li>{inline(lines[i][2:])}</li>")
                i += 1
            out.append("</ul>")
            continue
        para = []
        while i < len(lines) and lines[i].strip() and not re.match(r"(#{1,4} |\||[-*] )", lines[i]):
            para.append(lines[i])
            i += 1
        out.append(f"<p>{inline(' '.join(para))}</p>")
    return "\n".join(out)


src, dst, title = sys.argv[1], sys.argv[2], sys.argv[3]
body = convert(open(src).read())
open(dst, "w").write(f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>
body {{ font-family: 'IBM Plex Sans', Arial, sans-serif; color: #14213D; background: #F7F6F2; max-width: 1200px; margin: 40px auto; padding: 0 24px; line-height: 1.5; }}
h1, h2, h3 {{ color: #14213D; }} h2 {{ border-bottom: 2px solid #DDD9CF; padding-bottom: 4px; margin-top: 40px; }}
table {{ border-collapse: collapse; font-size: 13px; margin: 12px 0; }}
th {{ background: #ECEAE3; text-align: left; }} th, td {{ border: 1px solid #DDD9CF; padding: 4px 8px; }}
code {{ font-family: 'JetBrains Mono', monospace; font-size: 90%; }}
</style></head><body>
{body}
</body></html>
""")
