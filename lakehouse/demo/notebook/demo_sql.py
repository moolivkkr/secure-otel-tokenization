"""%%sql for the demo notebooks: runs a cell with Spark as one of the demo users.

    %%sql alice
    SELECT ... WHERE user_name_idx = {{index:username:tara.nguyen}}

Without a name the cell runs as the last user. A result with many columns is turned: one record per column. A token is shown as a grey label with its class; point at it for the text.
"""
import html
import os
import re
import sys

from IPython.core.magic import register_cell_magic
from IPython.display import HTML, display

sys.path.insert(0, "/work")
import shell as _shell  # noqa: E402

MAX_ROWS = 100
WIDE = 12  # more columns than this do not fit
MAX_TEXT = 300
CSS = ("<style>.lake{border-collapse:collapse;font-size:13px}.lake th{text-align:left;border-bottom:2px solid #888;padding:4px 10px}"
       ".lake td{text-align:left;border-bottom:1px solid #8884;padding:4px 10px;vertical-align:top;overflow-wrap:anywhere;min-width:70px}"
       ".lake .t{background:#8883;border-radius:4px;padding:1px 6px;font-family:monospace;font-size:12px;white-space:nowrap}</style>")
TOKEN = re.compile(r"tok:([a-z0-9_-]{1,32}):v[0-9]{1,6}:[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{38,}~")


def quiet(start):
    """Spark's process writes its messages to a file, not into the notebook."""
    keep = os.dup(2)
    with open("/tmp/spark.log", "ab") as log:
        os.dup2(log.fileno(), 2)
        try:
            return start()
        finally:
            os.dup2(keep, 2)
            os.close(keep)


demo = quiet(lambda: _shell.Shell(conf={"spark.ui.enabled": "true", "spark.ui.port": "4040", "spark.ui.showConsoleProgress": "false"}))
spark = demo.spark


def cell(value):
    """Escaped: log data can contain anything, also HTML."""
    if value is None:
        return "<i style='opacity:.5'>null</i>"
    out, at = [], 0
    for m in TOKEN.finditer(value):
        if m.start() > MAX_TEXT:
            break
        out += [html.escape(value[at:m.start()]), f"<span class='t' title='{html.escape(m[0])}'>tok:{m[1]} …{html.escape(m[0][-9:])}</span>"]
        at = m.end()
    rest = value[at:]
    return "".join(out) + html.escape(rest if len(rest) <= MAX_TEXT else rest[:MAX_TEXT] + "…")


def table(cols, rows, note):
    if len(cols) > WIDE:
        turned = [[c, *(r[i] for r in rows[:3])] for i, c in enumerate(cols)]
        note += f"; {sum(1 for r in turned if not any(r[1:]))} empty columns not shown"
        rows, cols = [r for r in turned if any(r[1:])], ["column", *(f"record {n + 1}" for n in range(min(3, len(rows))))]
    head = "".join(f"<th>{html.escape(c)}</th>" for c in cols)
    body = "".join("<tr>" + "".join(f"<td>{cell(v)}</td>" for v in r) + "</tr>" for r in rows[:MAX_ROWS])
    return HTML(f"{CSS}<table class='lake'><tr>{head}</tr>{body}</table><p><small>{html.escape(note)}</small></p>")


@register_cell_magic
def sql(line, text):
    user = line.strip() or demo.user or next(iter(demo.queries.values()))["user"]
    try:
        demo.sign_in(user)
        cols, rows, seconds = demo.sql(text.strip().rstrip(";"))
    except Exception as e:  # noqa: BLE001 - the cause, not the Java stack
        found = re.search(r"DetokError: (.*)", str(e))
        print("ERROR as %s: %s" % (user, (found[1] if found else str(e).split("\n\n")[0].split("\nJVM")[0])[:600]))
        return
    more = f", first {MAX_ROWS} shown" if len(rows) > MAX_ROWS else ""
    display(table(cols, rows, f"{len(rows)} rows{more}, {seconds:.1f} s, as {user}"))
