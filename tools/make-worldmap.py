#!/usr/bin/env python3
"""Build bulwark/static/world.json (the attack map's countries) from Natural Earth.

Natural Earth is public domain. Run once by the developers; the output is committed.
    python3 tools/make-worldmap.py [path/to/ne_110m_admin_0_countries.geojson]
"""
import json
import math
import sys
import urllib.request
from pathlib import Path

SRC = "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson"
OUT = Path(__file__).resolve().parents[1] / "bulwark" / "static" / "world.json"
W, H = 1000, 500                  # Robinson-ish proportions, Antarctica trimmed
LAT_TOP, LAT_BOT = 84.0, -58.0

# Robinson projection table (Snyder): latitude -> (X length, Y offset)
ROB = [(1.0000, 0.0000), (0.9986, 0.0620), (0.9954, 0.1240), (0.9900, 0.1860), (0.9822, 0.2480),
       (0.9730, 0.3100), (0.9600, 0.3720), (0.9427, 0.4340), (0.9216, 0.4958), (0.8962, 0.5571),
       (0.8679, 0.6176), (0.8350, 0.6769), (0.7986, 0.7346), (0.7597, 0.7903), (0.7186, 0.8435),
       (0.6732, 0.8936), (0.6213, 0.9394), (0.5722, 0.9761), (0.5322, 1.0000)]


def robinson(lon, lat):
    a = min(abs(lat), 89.999) / 5
    i = int(a)
    f = a - i
    x0, y0 = ROB[i]
    x1, y1 = ROB[min(i + 1, 18)]
    X, Y = x0 + (x1 - x0) * f, y0 + (y1 - y0) * f
    return 0.8487 * X * math.radians(lon), 1.3523 * Y * (1 if lat >= 0 else -1)


_, YT = robinson(0, LAT_TOP)
_, YB = robinson(0, LAT_BOT)
XM, _ = robinson(180, 0)


def proj(lon, lat):
    lat = max(LAT_BOT, min(LAT_TOP, lat))
    x, y = robinson(lon, lat)
    return round((x + XM) / (2 * XM) * W, 1), round((YT - y) / (YT - YB) * H, 1)


def ring_path(ring):
    pts, last = [], None
    for lon, lat in ring:
        p = proj(lon, lat)
        if p != last:
            pts.append(p)
            last = p
    if len(pts) < 3:
        return ""
    return "M" + "L".join(f"{x:g},{y:g}" for x, y in pts) + "Z"


def main():
    if len(sys.argv) > 1:
        gj = json.loads(Path(sys.argv[1]).read_text())
    else:
        with urllib.request.urlopen(SRC, timeout=60) as r:
            gj = json.loads(r.read())
    out = []
    for feat in gj["features"]:
        p = feat["properties"]
        cc = p.get("ISO_A2_EH") or p.get("ISO_A2")
        if not cc or cc == "-99" or p.get("CONTINENT") == "Antarctica":
            continue
        g = feat["geometry"]
        polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]
        d = "".join(ring_path(r) for poly in polys for r in poly[:1])     # outer rings are enough at this scale
        x, y = proj(p.get("LABEL_X", 0), p.get("LABEL_Y", 0))
        out.append({"cc": cc, "name": p.get("NAME_EN") or p["NAME"], "d": d, "x": x, "y": y})
    out.sort(key=lambda c: c["cc"])
    OUT.write_text(json.dumps({"w": W, "h": H, "source": "Natural Earth (public domain)", "countries": out},
                              separators=(",", ":")))
    print(f"{len(out)} countries -> {OUT} ({OUT.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
