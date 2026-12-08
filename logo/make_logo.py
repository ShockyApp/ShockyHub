"""Generates the Shocky logo: an amber bolt on a graphite tile, with radio arcs for the 433 MHz link.

Run from the repo root:  uv run python logo/make_logo.py
Writes server/static/logo.svg (used as the favicon and next to the wordmark).
Colours match server/static/ui.css (--card, --line-strong, --accent).
"""
from math import cos, radians, sin
from pathlib import Path

SIZE = 64                     # viewBox is SIZE x SIZE
C = SIZE / 2                  # centre
TILE, RADIUS = "#19191b", 14  # tile colour and corner radius
EDGE = "rgba(237,237,237,0.16)"
AMBER = "#f0a83c"

# Bolt outline, drawn on the 64 grid: top tip, down-left to the waist, bottom tip, back up
BOLT = [(37, 8), (18, 35), (30, 35), (27, 56), (46, 28), (34, 28)]

# Radio arcs on both sides of the bolt: (radius, stroke width, opacity), inner to outer
ARCS = [(20, 3.5, 0.75), (26.5, 3.5, 0.4)]
SPREAD = 32                   # half-angle of each arc in degrees, centred on 3 and 9 o'clock


def arc(r: float, middle: float) -> str:
    a, b = radians(middle - SPREAD), radians(middle + SPREAD)
    x1, y1, x2, y2 = C + r * cos(a), C + r * sin(a), C + r * cos(b), C + r * sin(b)
    return f"M{x1:.2f} {y1:.2f}A{r} {r} 0 0 1 {x2:.2f} {y2:.2f}"


def svg() -> str:
    bolt = "M" + "L".join(f"{x} {y}" for x, y in BOLT) + "Z"
    arcs = "".join(
        f'<path d="{arc(r, m)}" stroke-width="{w}" stroke-opacity="{o}"/>'
        for r, w, o in ARCS for m in (0, 180)
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {SIZE} {SIZE}">'
        "<title>Shocky</title>"
        f'<rect x="0.5" y="0.5" width="{SIZE - 1}" height="{SIZE - 1}" rx="{RADIUS}" fill="{TILE}" stroke="{EDGE}"/>'
        f'<g fill="none" stroke="{AMBER}" stroke-linecap="round">{arcs}</g>'
        f'<path d="{bolt}" fill="{AMBER}" stroke="{AMBER}" stroke-width="1.5" stroke-linejoin="round"/>'
        "</svg>\n"
    )


if __name__ == "__main__":
    out = Path(__file__).resolve().parent.parent / "server" / "static" / "logo.svg"
    out.write_text(svg(), encoding="utf-8")
    print(f"wrote {out}")
