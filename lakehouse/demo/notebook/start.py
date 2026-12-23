"""Writes the notebook of this tenant from ../queries/<tenant>/*.sql, then starts JupyterLab. Changes made in the browser
are lost when the container stops, so every demo starts clean."""
import json
import os
import shutil
import sys

TENANT = os.environ["LAKE_TENANTS"]
NAME, NS, MAIN, FIRST, FILTER = {
    "endpoint": ("Endpoint security: a password spray that succeeded", "endpoint.security", "authentication", "tina", "user_name_idx IS NOT NULL"),
    "payments": ("Payments: card testing, fraud, and where the money went", "payments.payments", "payment_events", "frank", "card_idx IS NOT NULL"),
}[TENANT]


SETTINGS = {  # of JupyterLab, for a presentation: no questions about news, and tabs of one notebook do not save over each other
    "apputils-extension/notification": {"fetchNews": "false", "checkForUpdates": False},
    "docmanager-extension/plugin": {"autosave": False},
    "notebook-extension/tracker": {"windowingMode": "none"},  # every cell is laid out at once, so a link can scroll to one
}


def md(text, **more):
    return dict({"cell_type": "markdown", "metadata": {}, "source": text}, **more)


def code(text):
    return {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [], "source": text}


def main():
    os.environ["HOME"] = "/tmp"
    sys.path.insert(0, "/work")
    import shell
    cells = [
        md(f"# {NAME}\n\nSpark SQL on Iceberg tables in S3. Personal data is stored as tokens; `detok(...)` reveals it on SELECT, "
           "if the person who asks may see it.\n\n`%%sql alice` runs a cell as alice. Run cells with Shift+Enter. "
           f"Spark's own view of each query: [Spark UI](http://localhost:{os.environ['SPARK_UI_PORT']}/SQL/)."),
        code("from demo_sql import spark, demo   # starts Spark, about 10 seconds"),
        md("## The data"),
        code(f"%%sql {FIRST}\nSHOW TABLES IN {NS}"),
        code(f"%%sql\nSELECT * FROM {NS}.{MAIN} WHERE {FILTER} LIMIT 2"),
        code(f"%%sql\nSELECT source, count(*) AS records, min(event_time) AS first, max(event_time) AS last\nFROM {NS}.{MAIN} GROUP BY source ORDER BY records DESC"),
        md("## The story"),
    ]
    for name, q in shell.load().items():
        cells += [md(f"### {name[:2]}. {q['title']}\n\n**{q['user']}**: {q['say']}", id=f"q{name[:2]}"), code(f"%%sql {q['user']}\n{q['sql']}")]
    os.makedirs("/tmp/demo", exist_ok=True)
    with open(f"/tmp/demo/{TENANT}.ipynb", "w", encoding="utf-8") as f:
        json.dump({"cells": [dict({"id": f"c{i}"}, **c) for i, c in enumerate(cells)], "nbformat": 4, "nbformat_minor": 5,
                   "metadata": {"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"}}}, f)
    for name, value in SETTINGS.items():
        path = f"/tmp/.jupyter/lab/user-settings/@jupyterlab/{name}.jupyterlab-settings"
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(value, f)
    shutil.copytree("/work/notebook/open-at-cell", "/tmp/.local/share/jupyter/labextensions/open-at-cell")
    os.environ["PYTHONPATH"] = "/work/notebook:/work:" + os.environ["PYTHONPATH"]
    # The access token comes from JUPYTER_TOKEN; demo.sh publishes the port on this machine's loopback only.
    os.execvp("jupyter", ["jupyter", "lab", "--ip=0.0.0.0", "--port=8888", "--no-browser", "--ServerApp.root_dir=/tmp/demo",
                          "--ServerApp.terminals_enabled=False", "--LabApp.news_url=None", "--LabApp.check_for_updates_class=jupyterlab.NeverCheckForUpdate"])


main()
