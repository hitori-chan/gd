"""Draw the docs' charts from research.json, and the README's terminal from
demo.txt: `python docs/img/charts.py`.

Standard library only. Each chart is an SVG with its light and dark colours
(prefers-color-scheme), a transparent background and a value label on every
mark, so it reads on GitHub's light and dark pages and without colour.
"""

import json
import pathlib
from xml.sax.saxutils import escape

HERE = pathlib.Path(__file__).resolve().parent
W = 720
FONT = 'system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif'

STYLE = f"""<style>
text {{ font-family: {FONT}; }}
.title {{ font-size: 15px; font-weight: 600; fill: #0b0b0b; }}
.sub {{ font-size: 12px; fill: #52514e; }}
.lab {{ font-size: 12px; fill: #0b0b0b; }}
.val {{ font-size: 12px; fill: #52514e; }}
.base {{ stroke: #c3c2b7; stroke-width: 1; }}
.track {{ fill: #e1e0d9; }}
.s1 {{ fill: #2a78d6; }} .s2 {{ fill: #eb6834; }}
@media (prefers-color-scheme: dark) {{
  .title, .lab {{ fill: #f0efec; }}
  .sub, .val {{ fill: #c3c2b7; }}
  .base {{ stroke: #383835; }}
  .track {{ fill: #383835; }}
  .s1 {{ fill: #3987e5; }} .s2 {{ fill: #d95926; }}
}}
</style>"""


def svg(h, body, title):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{h}" '
        f'viewBox="0 0 {W} {h}" role="img" aria-label="{escape(title)}">\n'
        f"<title>{escape(title)}</title>\n{STYLE}\n{body}\n</svg>\n"
    )


def text(x, y, s, cls, anchor="start"):
    return f'<text x="{x:.1f}" y="{y:.1f}" class="{cls}" text-anchor="{anchor}">{escape(str(s))}</text>'


def bar_h(x, y, w, h, cls, r=4):
    """A horizontal bar standing on x, its far end rounded."""
    if w <= 0:
        return ""
    r = min(r, w, h / 2)
    return (
        f'<path class="{cls}" d="M{x:.1f},{y:.1f} h{w - r:.1f} '
        f"a{r},{r} 0 0 1 {r},{r} v{h - 2 * r:.1f} a{r},{r} 0 0 1 {-r},{r} "
        f'h{-(w - r):.1f} z"/>'
    )


def head(title, sub):
    return [text(16, 24, title, "title"), text(16, 42, sub, "sub")]


def num(v):
    return f"{v:,}"


def legend(keys):
    """A swatch and a name for each (class, name), under the title."""
    out, x = [], 16
    for cls, lab in keys:
        out.append(f'<rect class="{cls}" x="{x:.1f}" y="54" width="12" height="12" rx="2"/>')
        out.append(text(x + 18, 64, lab, "lab"))
        x += 34 + 6.2 * len(lab)
    return out


def meters(name, title, sub, keys, groups, label_w=200, share=False):
    """Counts out of their own totals, on one scale: each bar on a grey
    track as long as its total, or with `share` all tracks as long. `keys`:
    the legend; `groups`: rows of label, class, value, total and a note."""
    top, bar, gap, group_gap = 80, 16, 4, 14
    x0, x1 = 16 + label_w, W - 190
    vmax = max(r["of"] for g in groups for r in g)
    out = head(title, sub) + legend(keys)
    y = top
    for g in groups:
        for r in g:
            w, all_w = ((x1 - x0) * r[k] / (r["of"] if share else vmax) for k in ("value", "of"))
            out.append(text(x0 - 10, y + bar / 2 + 4, r["label"], "lab", "end"))
            out.append(bar_h(x0, y, all_w, bar, "track"))
            out.append(bar_h(x0, y, w, bar, r["class"]))
            v = f"{num(r['value'])} of {num(r['of'])}" + (f"; {r['note']}" if "note" in r else "")
            out.append(text(x0 + all_w + 6, y + bar / 2 + 4, v, "val"))
            y += bar + gap
        y += group_gap
    out.append(f'<line class="base" x1="{x0}" y1="{top - 4}" x2="{x0}" y2="{y - group_gap}"/>')
    (HERE / f"{name}.svg").write_text(svg(y, "\n".join(out), title))


TERMINAL = """<style>
text { font: 13px ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", monospace;
  white-space: pre; fill: #c9d1d9; }
.prompt { fill: #7ee787; } .cmd { fill: #ffffff; font-weight: 600; } .bar { fill: #8b949e; }
</style>"""


def terminal(name, title, session):
    """A dark terminal window holding `session`, what gd printed as it
    printed it; a line starting with `$ ` is a command. Each line's length is
    set, so columns line up in whatever monospace font the reader has."""
    cw, lh, pad, top = 7.8, 20, 22, 40
    rows = session.rstrip("\n").split("\n")
    w = round(max(map(len, rows)) * cw) + 2 * pad
    h = top + len(rows) * lh + pad

    def span(x, y, s, cls):
        n = len(s) * cw
        return f'<text x="{x:.1f}" y="{y}" class="{cls}" textLength="{n:.1f}" xml:space="preserve">{escape(s)}</text>'

    out = [
        f'<rect x=".5" y=".5" width="{w - 1}" height="{h - 1}" rx="10" fill="#0d1117" stroke="#30363d"/>',
        *(
            f'<circle cx="{pad + i * 20}" cy="20" r="6" fill="{c}"/>'
            for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840"))
        ),
        f'<text x="{w / 2:.1f}" y="24.5" class="bar" text-anchor="middle">{escape(title)}</text>',
    ]
    for i, row in enumerate(rows):
        y = top + 17 + i * lh
        if row.startswith("$ "):
            out += [span(pad, y, "$", "prompt"), span(pad + 2 * cw, y, row[2:], "cmd")]
        elif row:
            lead = len(row) - len(row.lstrip())
            out.append(span(pad + lead * cw, y, row.lstrip(), "out"))
    (HERE / f"{name}.svg").write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" '
        f'aria-label="{escape(title)}">\n<title>{escape(title)}</title>\n{TERMINAL}\n' + "\n".join(out) + "\n</svg>\n"
    )


def main():
    terminal("demo", "gd", (HERE / "demo.txt").read_text())

    r = json.loads((HERE / "research.json").read_text())
    meters(
        "research-rust",
        "A Rust program's literals found as strings of their own",
        "One stripped program for three targets, against rustc's own list of its literals",
        [("s1", "with gd"), ("s2", "Ghidra alone"), ("track", "the program's literals")],
        r["rust_literals"]["groups"],
        label_w=190,
    )
    meters(
        "research-known",
        "Questions answered as the compiler and the linker do",
        "121 small programs, stripped, for twelve targets; the kinds with the most questions, each as a share",
        [("s1", "with gd"), ("s2", "Ghidra alone"), ("track", "all of that kind")],
        r["known_answers"]["groups"],
        label_w=215,
        share=True,
    )


if __name__ == "__main__":
    main()
