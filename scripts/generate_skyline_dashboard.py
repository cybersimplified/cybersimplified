#!/usr/bin/env python3
"""Generate the NullNoob v3 skyline-reflection profile dashboard (5 crisp, lag-free SVG panels).

Pure Python standard library. Designed to be re-run every 6 hours by GitHub Actions.
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import io
import json
import math
import os
import random
import re
import urllib.request
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from xml.sax.saxutils import escape

VERSION = "3.0"
UA = "cybersimplified-profile-dashboard/%s (+https://github.com/cybersimplified/cybersimplified)" % VERSION
TIMEOUT = 20
MAX_BYTES = 8 * 1024 * 1024

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SEC_URL = "https://getfinancesimplified.com/feeds/insider-buys.xml"
VIX_URL = "https://fred.stlouisfed.org/graph/fredgraph.csv?id=VIXCLS"
FNG_URL = "https://api.alternative.me/fng/?limit=8"
BTC_URL = "https://api.coinbase.com/v2/prices/BTC-USD/spot"
ETH_URL = "https://api.coinbase.com/v2/prices/ETH-USD/spot"
MCP_URLS = {
    "finance": "https://getfinancesimplified.com/api/mcp",
    "cyber": "https://getcybersimplified.com/mcp",
    "crypto": "https://getcryptosimplified.com/mcp",
}
MCP_FALLBACK = {"finance": 23, "cyber": 18, "crypto": 18}

HERO_W, HERO_H = 960, 218
CARD_W, CARD_H = 320, 356
FOOT_W, FOOT_H = 960, 116
SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, 'Helvetica Neue', Arial, sans-serif"
MONO = "ui-monospace, 'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, monospace"

# Palette: strictly midnight navy, sapphire, ice cyan, emerald, amber-gold, cool white, beacon red.
# Zero purple, violet, magenta, or indigo.
BORDER_GLASS = "#23578a"
BORDER_INNER = "#123254"

CYAN = "#38bdf8"
CYAN_BRIGHT = "#7dd3fc"
EMERALD = "#10b981"
EMERALD_BRIGHT = "#34d399"
AMBER = "#f59e0b"
AMBER_BRIGHT = "#fbbf24"
SKY_ETH = "#60a5fa"
BEACON_RED = "#ef4444"
BEACON_WARM = "#f97316"

TXT_WHITE = "#f8fafc"
TXT_PRIMARY = "#dbeafe"
TXT_LIGHT = "#cbd5e1"
TXT_MUTED = "#93b4d8"
TXT_DIM = "#6d93ba"


def esc(value) -> str:
    s = "" if value is None else str(value)
    s = "".join(ch for ch in s if ch in "\t\n" or ord(ch) >= 32)
    s = s.replace("\u2014", "-").replace("\u2013", "-")
    return escape(s, {'"': "&quot;", "'": "&#39;"})


def clean(value, limit: int = 200) -> str:
    s = re.sub(r"\s+", " ", "" if value is None else str(value)).strip()
    if len(s) > limit:
        s = s[: max(1, limit - 1)].rstrip() + "\u2026"
    return s


def f(v: float) -> str:
    s = "%.2f" % v
    return s.rstrip("0").rstrip(".") if "." in s else s


def fetch(url: str, data: bytes | None = None, headers: dict | None = None, timeout: int = TIMEOUT, attempts: int = 2) -> bytes:
    last = None
    for _ in range(attempts):
        try:
            return _fetch_once(url, data, headers, timeout)
        except Exception as e:
            last = e
    raise last


def _fetch_once(url: str, data: bytes | None = None, headers: dict | None = None, timeout: int = TIMEOUT) -> bytes:
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError("HTTP %s" % resp.status)
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise RuntimeError("response too large")
    return body


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def fmt_date(iso: str) -> str:
    try:
        return dt.date.fromisoformat(iso[:10]).strftime("%b %d")
    except Exception:
        return iso


_NARROW = set(" iljtfIr.,:;'!|/\\")
_WIDE = set("mwMW@%")


def est_width(s: str, size: float, weight: int = 400, mono: bool = False) -> float:
    if mono:
        return len(s) * size * 0.62 * 1.08
    em = 0.0
    for ch in s:
        if ch in _NARROW:
            em += 0.34
        elif ch in _WIDE:
            em += 0.96
        elif ch.isdigit():
            em += 0.62
        elif ch.isupper():
            em += 0.74
        elif ord(ch) > 0x2000:
            em += 0.85
        else:
            em += 0.58
    return em * size * (1.05 if weight >= 600 else 1.0) * 1.08


def fit_px(value, max_px: float, size: float, weight: int = 400, mono: bool = False) -> str:
    s = clean(value, 240)
    if est_width(s, size, weight, mono) <= max_px:
        return s
    base = s.rstrip("\u2026").rstrip()
    while base and est_width(base + "\u2026", size, weight, mono) > max_px:
        base = base[:-1].rstrip()
    return base + "\u2026"


def compact_shares(value) -> str:
    raw = ("" if value is None else str(value)).replace(",", "").strip()
    try:
        n = int(raw)
    except ValueError:
        return "" if value is None else str(value)
    if n < 0:
        return str(value)
    for threshold, div, suffix in ((1_000_000_000, 1_000_000_000, "B"), (1_000_000, 1_000_000, "M"), (10_000, 1_000, "K")):
        if n >= threshold:
            t = ("%.2f" % (n / div)).rstrip("0").rstrip(".")
            return t + suffix
    return "{:,}".format(n)


def fit_line_keep_suffix(prefix: str, suffix: str, max_px: float, size: float, weight: int = 400) -> str:
    full = prefix + suffix
    if est_width(full, size, weight) <= max_px:
        return full
    room = max_px - est_width(suffix, size, weight)
    if room <= 0 or not prefix:
        return fit_px(full, max_px, size, weight)
    return fit_px(prefix, room, size, weight).rstrip() + suffix


def tx(x, y, s, size=12, fill=TXT_PRIMARY, weight=400, anchor="start", family=None, ls=None) -> str:
    extra = ' letter-spacing="%s"' % ls if ls is not None else ""
    return ('<text x="%s" y="%s" font-family="%s" font-size="%s" font-weight="%s" fill="%s" text-anchor="%s"%s>%s</text>'
            % (f(x), f(y), family or SANS, f(size), weight, fill, anchor, extra, esc(s)))


def polar(cx, cy, r, deg):
    a = math.radians(deg)
    return cx + r * math.cos(a), cy + r * math.sin(a)


def arc(cx, cy, r, a0, a1) -> str:
    x0, y0 = polar(cx, cy, r, a0)
    x1, y1 = polar(cx, cy, r, a1)
    large = 1 if abs(a1 - a0) > 180 else 0
    sweep = 1 if a1 > a0 else 0
    return "M %s %s A %s %s 0 %d %d %s %s" % (f(x0), f(y0), f(r), f(r), large, sweep, f(x1), f(y1))


def get_kev() -> dict:
    d = json.loads(fetch(KEV_URL).decode("utf-8"))
    vulns = d.get("vulnerabilities") or []
    if not vulns:
        raise ValueError("KEV catalog empty")
    rows = sorted(vulns, key=lambda v: (str(v.get("dateAdded", "")), str(v.get("cveID", ""))), reverse=True)
    out = []
    for v in rows[:4]:
        cve = str(v.get("cveID", ""))
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            cve = clean(cve, 20)
        vendor = clean(v.get("vendorProject", ""), 40)
        product = clean(v.get("product", ""), 40)
        name = clean(v.get("vulnerabilityName", ""), 160)
        short = name
        if vendor and short.lower().startswith(vendor.lower() + " "):
            short = short[len(vendor) + 1 :]
        if short.lower().endswith(" vulnerability"):
            short = short[: -len(" vulnerability")]
        out.append({"cve": cve, "vendor": vendor, "product": product, "title": clean(short or name, 90), "added": clean(v.get("dateAdded", ""), 10)})
    return {"rows": out, "count": int(d.get("count") or len(vulns)), "version": clean(d.get("catalogVersion", ""), 20), "fetched": utc_now().isoformat(), "cached": False}


def get_sec() -> dict:
    root = ET.fromstring(fetch(SEC_URL, timeout=45, attempts=3))
    items = []
    for it in root.iter("item"):
        title = clean(it.findtext("title", ""), 120)
        desc = clean(it.findtext("description", ""), 300)
        pub = it.findtext("pubDate", "") or ""
        try:
            date = parsedate_to_datetime(pub).date().isoformat()
        except Exception:
            date = ""
        m = re.search(r"bought ([\d,]+) shares of ([A-Z0-9.\-]+)", desc)
        who = re.sub(r"\s+on the open market$", "", title)
        who = re.sub(r"\s+bought\s+[A-Z0-9.\-]+$", "", who)
        if not title:
            continue
        items.append({"who": clean(who, 60), "shares": m.group(1) if m else "", "ticker": m.group(2) if m else "", "date": date, "desc": desc})
        if len(items) >= 4:
            break
    if not items:
        raise ValueError("insider feed empty")
    return {"items": items, "fetched": utc_now().isoformat(), "cached": False}


def get_vix() -> dict:
    rows = list(csv.reader(io.StringIO(fetch(VIX_URL).decode("utf-8", "replace"))))
    obs = []
    for r in rows[1:]:
        if len(r) < 2:
            continue
        try:
            obs.append((dt.date.fromisoformat(r[0].strip()).isoformat(), float(r[1])))
        except ValueError:
            continue
    if not obs:
        raise ValueError("VIX empty")
    obs = obs[-30:]
    return {"history": obs, "value": obs[-1][1], "date": obs[-1][0], "prev": obs[-2][1] if len(obs) > 1 else None, "fetched": utc_now().isoformat(), "cached": False}


def get_fng() -> dict:
    d = json.loads(fetch(FNG_URL).decode("utf-8"))
    data = d.get("data") or []
    if not data:
        raise ValueError("F&G empty")
    hist = []
    for item in data:
        val = int(item["value"])
        if not 0 <= val <= 100:
            raise ValueError("F&G out of range")
        ts = int(item["timestamp"])
        hist.append({"value": val, "label": clean(item.get("value_classification", ""), 20), "date": dt.datetime.fromtimestamp(ts, dt.timezone.utc).date().isoformat()})
    hist.reverse()
    return {"history": hist, "value": hist[-1]["value"], "label": hist[-1]["label"], "date": hist[-1]["date"], "fetched": utc_now().isoformat(), "cached": False}


def _coinbase(url: str) -> float:
    d = json.loads(fetch(url).decode("utf-8"))
    v = float(d["data"]["amount"])
    if not v > 0:
        raise ValueError("bad price")
    return v


def get_prices() -> dict:
    return {"btc": _coinbase(BTC_URL), "eth": _coinbase(ETH_URL), "source": "Coinbase", "fetched": utc_now().isoformat(), "cached": False}


def get_mcp() -> dict:
    out = {}
    for k, url in MCP_URLS.items():
        try:
            body = fetch(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(), headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
            t = body.decode("utf-8", "replace")
            if t.lstrip().startswith("event:") or t.lstrip().startswith("data:"):
                t = [ln[5:] for ln in t.splitlines() if ln.startswith("data:")][0]
            n = len(json.loads(t)["result"]["tools"])
            if n <= 0:
                raise ValueError("no tools")
            out[k] = n
        except Exception:
            out[k] = None
    if all(v is None for v in out.values()):
        raise ValueError("all MCP endpoints failed")
    out["fetched"] = utc_now().isoformat()
    out["cached"] = False
    return out


def load_previous(paths: list) -> dict:
    merged: dict = {}
    for p in paths:
        try:
            root = ET.parse(p).getroot()
        except Exception:
            continue
        for el in root.iter():
            if el.tag.endswith("metadata") and el.get("id") == "dashboard-state":
                try:
                    st = json.loads(base64.b64decode((el.text or "").strip()).decode("utf-8"))
                except Exception:
                    continue
                for k, v in st.items():
                    merged.setdefault(k, v)
    return merged


def resolve(name: str, fn, prev: dict, status: list):
    try:
        data = fn()
        status.append("%s: live" % name)
        return data
    except Exception as e:
        old = prev.get(name)
        if old:
            old = json.loads(json.dumps(old))
            old["cached"] = True
            status.append("%s: FAILED (%s); reused cached" % (name, e))
            return old
        status.append("%s: FAILED (%s); no cache" % (name, e))
        return None


def mcp_counts(mcp: dict | None, prev: dict) -> dict:
    out = {}
    old = prev.get("mcp") or {}
    for k in ("finance", "cyber", "crypto"):
        v = (mcp or {}).get(k)
        if v is None:
            v = old.get(k) or MCP_FALLBACK[k]
        out[k] = int(v)
    return out


def meta_block(state: dict) -> str:
    payload = base64.b64encode(json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")).decode("ascii")
    return '<metadata id="dashboard-state">%s</metadata>' % payload


def wrap_svg(w: int, h: int, title: str, desc: str, defs: str, body: str, state: dict) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-label="%s">\n'
        '<title>%s</title>\n<desc>%s</desc>\n%s\n<defs>\n%s\n</defs>\n%s\n</svg>\n'
        % (w, h, w, h, esc(title), esc(title), esc(desc), meta_block(state), defs.strip(), body.strip())
    )


HERO_TOWERS_FAR = [
    (0, 42, 138), (36, 30, 118), (64, 48, 128), (110, 34, 108), (150, 50, 134),
    (206, 38, 120), (242, 46, 138), (294, 52, 124), (348, 42, 140), (392, 54, 146),
    (448, 48, 140), (498, 46, 144), (546, 52, 134), (602, 40, 122), (646, 48, 130),
    (696, 44, 114), (744, 46, 126), (792, 38, 112), (832, 48, 132), (882, 40, 118), (920, 44, 136),
]

HERO_TOWERS_FRONT = [
    (12, 46, 116, "banded", None),
    (54, 34, 88, "curtain", "red"),
    (84, 52, 102, "glass", "white"),
    (132, 44, 66, "stepped", "red"),
    (174, 36, 124, "banded", None),
    (206, 54, 102, "glass", "white"),
    (262, 34, 134, "curtain", None),
    (298, 44, 148, "banded", None),
    (346, 38, 156, "glass", None),
    (390, 42, 142, "curtain", None),
    (528, 40, 144, "curtain", None),
    (574, 38, 156, "glass", None),
    (618, 46, 146, "banded", None),
    (672, 36, 130, "banded", None),
    (706, 52, 76, "stepped", "red"),
    (756, 42, 106, "curtain", "amber"),
    (794, 54, 58, "glass", "red"),
    (846, 42, 96, "banded", "white"),
    (886, 46, 126, "curtain", None),
    (928, 36, 104, "glass", "red"),
]

REFLECTION_COLS = [
    (26, 18, "#38bdf8", 0.22, 0.55), (62, 16, "#f8fafc", 0.30, 0.80), (70, 5, "#ef4444", 0.28, 0.65),
    (96, 26, "#60a5fa", 0.26, 0.72), (142, 24, "#dbeafe", 0.34, 0.92), (153, 4, "#ef4444", 0.30, 0.88),
    (184, 14, "#38bdf8", 0.18, 0.52), (220, 28, "#7dd3fc", 0.24, 0.76), (272, 14, "#3b82f6", 0.18, 0.45),
    (312, 20, "#38bdf8", 0.16, 0.42), (360, 14, "#60a5fa", 0.14, 0.35), (402, 18, "#10b981", 0.20, 0.52),
    (452, 24, "#dbeafe", 0.24, 0.64), (496, 18, "#10b981", 0.20, 0.54), (542, 16, "#60a5fa", 0.16, 0.40),
    (592, 18, "#38bdf8", 0.15, 0.38), (636, 20, "#f59e0b", 0.18, 0.48), (682, 18, "#60a5fa", 0.22, 0.58),
    (718, 28, "#dbeafe", 0.34, 0.95), (731, 4, "#ef4444", 0.30, 0.88), (768, 22, "#fbbf24", 0.22, 0.68),
    (808, 30, "#f8fafc", 0.36, 1.00), (820, 5, "#ef4444", 0.32, 0.92), (858, 22, "#7dd3fc", 0.26, 0.74),
    (898, 20, "#38bdf8", 0.22, 0.60), (938, 16, "#dbeafe", 0.24, 0.72), (945, 4, "#ef4444", 0.24, 0.62),
]


def _tower_windows_path(x: float, top: float, w: float, bottom: float, style: str, rng: random.Random) -> tuple[str, str]:
    white_segs: list[str] = []
    blue_segs: list[str] = []
    pad = 4.0
    if style == "glass":
        y = top + 7
        while y < bottom - 4:
            if rng.random() < 0.72:
                sx, ex = x + pad, x + w - pad
                if rng.random() < 0.45 and w > 38:
                    mid = sx + (ex - sx) * rng.uniform(0.32, 0.66)
                    (white_segs if rng.random() < 0.38 else blue_segs).append("M%s %sH%s" % (f(sx), f(y), f(mid - 3.5)))
                    (blue_segs if rng.random() < 0.6 else white_segs).append("M%s %sH%s" % (f(mid + 3.5), f(y), f(ex)))
                else:
                    (white_segs if rng.random() < 0.32 else blue_segs).append("M%s %sH%s" % (f(sx), f(y), f(ex)))
            y += 5.0
    elif style == "curtain":
        step = max(6.0, (w - 8) / max(3, int(w / 9)))
        cx = x + 5
        while cx < x + w - 4:
            blue_segs.append("M%s %sV%s" % (f(cx), f(top + rng.uniform(6, 18)), f(bottom - rng.uniform(2, 12))))
            cx += step
        y = top + 8
        while y < bottom - 4:
            if rng.random() < 0.48:
                sx = x + 5 + rng.uniform(0, 6)
                ex = x + w - 5 - rng.uniform(0, 8)
                if ex > sx + 5:
                    white_segs.append("M%s %sH%s" % (f(sx), f(y), f(ex)))
            y += 7.0
    elif style == "stepped":
        y = top + 5
        while y < bottom - 4:
            inset = 4.0 if y > top + 20 else 7.0
            sx, ex = x + inset, x + w - inset
            if ex > sx + 6 and rng.random() < 0.78:
                target = white_segs if (y < top + 14 or rng.random() < 0.36) else blue_segs
                seg_w = rng.uniform(0.45, 1.0) * (ex - sx)
                start = sx if rng.random() < 0.5 else ex - seg_w
                target.append("M%s %sH%s" % (f(start), f(y), f(start + seg_w)))
            y += 4.6
    else:
        y = top + 6
        while y < bottom - 4:
            if rng.random() < 0.65:
                cols = max(2, int((w - 8) / 10))
                cw = (w - 8) / cols
                for c in range(cols):
                    if rng.random() < 0.66:
                        sx = x + 4 + c * cw + 1
                        (white_segs if rng.random() < 0.34 else blue_segs).append("M%s %sH%s" % (f(sx), f(y), f(sx + cw - 2.6)))
            y += 5.5
    return "".join(white_segs), "".join(blue_segs)


def render_hero(mcp: dict, total_mcp: int, state: dict) -> str:
    rng = random.Random(20261223)
    water_y = 190
    defs = """
<linearGradient id="sky" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0%" stop-color="#020813"/>
  <stop offset="32%" stop-color="#051428"/>
  <stop offset="68%" stop-color="#0c2a4d"/>
  <stop offset="90%" stop-color="#174a7c"/>
  <stop offset="100%" stop-color="#1f5d96"/>
</linearGradient>
<radialGradient id="horizonGlow" cx="50%" cy="95%" r="64%">
  <stop offset="0%" stop-color="#5cb3f5" stop-opacity="0.44"/>
  <stop offset="40%" stop-color="#1f68ad" stop-opacity="0.28"/>
  <stop offset="100%" stop-color="#051428" stop-opacity="0"/>
</radialGradient>
<radialGradient id="titleVeil" cx="50%" cy="48%" r="44%">
  <stop offset="0%" stop-color="#020a18" stop-opacity="0.88"/>
  <stop offset="62%" stop-color="#030f22" stop-opacity="0.58"/>
  <stop offset="100%" stop-color="#030f22" stop-opacity="0"/>
</radialGradient>
<linearGradient id="towerBody" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0%" stop-color="#0b2340"/>
  <stop offset="45%" stop-color="#071930"/>
  <stop offset="100%" stop-color="#030c1a"/>
</linearGradient>
<linearGradient id="towerEdge" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0%" stop-color="#bae6fd" stop-opacity="0.75"/>
  <stop offset="50%" stop-color="#38bdf8" stop-opacity="0.35"/>
  <stop offset="100%" stop-color="#0c284a" stop-opacity="0.1"/>
</linearGradient>
<linearGradient id="waterHero" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0%" stop-color="#0d3157"/>
  <stop offset="28%" stop-color="#061a33"/>
  <stop offset="100%" stop-color="#030f20"/>
</linearGradient>
<linearGradient id="horizonLine" x1="0" y1="0" x2="1" y2="0">
  <stop offset="0%" stop-color="#1d4f82" stop-opacity="0.35"/>
  <stop offset="20%" stop-color="#7dd3fc" stop-opacity="0.75"/>
  <stop offset="50%" stop-color="#e0f2fe" stop-opacity="0.88"/>
  <stop offset="80%" stop-color="#7dd3fc" stop-opacity="0.75"/>
  <stop offset="100%" stop-color="#1d4f82" stop-opacity="0.35"/>
</linearGradient>
<linearGradient id="pillBg" x1="0" y1="0" x2="1" y2="0">
  <stop offset="0%" stop-color="#071e38"/>
  <stop offset="50%" stop-color="#0a294a"/>
  <stop offset="100%" stop-color="#071e38"/>
</linearGradient>
"""
    parts = [
        '<rect width="%d" height="%d" fill="url(#sky)"/>' % (HERO_W, water_y),
        '<rect width="%d" height="%d" fill="url(#horizonGlow)"/>' % (HERO_W, water_y),
    ]

    star_parts = []
    for _ in range(30):
        sx, sy = rng.uniform(14, HERO_W - 14), rng.uniform(8, 108)
        if 290 < sx < 670 and 24 < sy < 92:
            continue
        star_parts.append('<circle cx="%s" cy="%s" r="%s" fill="%s" opacity="%s"/>' % (f(sx), f(sy), f(rng.uniform(0.6, 1.35)), "#e0f2fe" if rng.random() < 0.7 else "#bae6fd", f(rng.uniform(0.22, 0.72))))
    parts.append("<g>" + "".join(star_parts) + "</g>")

    far_paths = ["M%s %dV%sH%sV%dZ" % (f(x), water_y, f(top), f(x + w), water_y) for x, w, top in HERO_TOWERS_FAR]
    far_highlights = ["M%s %sH%s" % (f(x + 2), f(top + 3), f(x + w - 2)) for x, w, top in HERO_TOWERS_FAR]
    parts.append('<path d="%s" fill="#09213e" opacity="0.82"/>' % "".join(far_paths))
    parts.append('<path d="%s" stroke="#2d6da8" stroke-width="1" opacity="0.45" fill="none"/>' % "".join(far_highlights))

    tower_rects, white_all, blue_all, edge_paths, crown_paths, beacons = [], [], [], [], [], []
    for x, w, top, style, beacon in HERO_TOWERS_FRONT:
        tower_rects.append('<rect x="%s" y="%s" width="%s" height="%s" fill="url(#towerBody)"/>' % (f(x), f(top), f(w), f(water_y - top)))
        if style == "stepped":
            cw = w * 0.62
            cx = x + (w - cw) / 2
            tower_rects.append('<rect x="%s" y="%s" width="%s" height="14" fill="#0c2645"/>' % (f(cx), f(top - 12), f(cw)))
            crown_paths.append("M%s %sH%s" % (f(cx), f(top - 12), f(cx + cw)))
            spire_x, spire_top = cx + cw / 2, top - 24
        else:
            spire_x, spire_top = x + w * 0.5, top - (12 if beacon else 0)
        edge_paths.append("M%s %sV%dM%s %sV%d" % (f(x + 0.5), f(top), water_y, f(x + w - 0.5), f(top), water_y))
        crown_paths.append("M%s %sH%s" % (f(x), f(top + 0.7), f(x + w)))
        w_d, b_d = _tower_windows_path(x, top, w, water_y, style, rng)
        if w_d:
            white_all.append(w_d)
        if b_d:
            blue_all.append(b_d)
        if beacon:
            bcol = BEACON_RED if beacon == "red" else (AMBER_BRIGHT if beacon == "amber" else "#e0f2fe")
            if beacon in ("red", "amber"):
                edge_paths.append("M%s %sV%s" % (f(spire_x), f(spire_top), f(top)))
                beacons.append('<circle cx="%s" cy="%s" r="5" fill="%s" opacity="0.22"/>' % (f(spire_x), f(spire_top), bcol))
                beacons.append('<circle cx="%s" cy="%s" r="1.9" fill="%s"/>' % (f(spire_x), f(spire_top), bcol))
            else:
                beacons.append('<circle cx="%s" cy="%s" r="3.5" fill="%s" opacity="0.24"/>' % (f(x + 5), f(top + 1), bcol))
                beacons.append('<circle cx="%s" cy="%s" r="1.3" fill="%s"/>' % (f(x + 5), f(top + 1), bcol))

    parts.append("".join(tower_rects))
    parts.append('<path d="%s" stroke="#38bdf8" stroke-width="1.3" stroke-opacity="0.52" fill="none"/>' % "".join(blue_all))
    parts.append('<path d="%s" stroke="#e0f2fe" stroke-width="1.4" stroke-opacity="0.72" fill="none"/>' % "".join(white_all))
    parts.append('<path d="%s" stroke="url(#towerEdge)" stroke-width="1" fill="none"/>' % "".join(edge_paths))
    parts.append('<path d="%s" stroke="#bae6fd" stroke-width="1.4" stroke-opacity="0.78" fill="none"/>' % "".join(crown_paths))
    parts.append("".join(beacons))

    parts.append('<rect x="0" y="%d" width="%d" height="%d" fill="url(#waterHero)"/>' % (water_y, HERO_W, HERO_H - water_y))
    parts.append("".join('<rect x="%s" y="%d" width="%s" height="%d" fill="%s" opacity="%s"/>' % (f(rx), water_y + 1, f(rw), HERO_H - water_y - 1, rcol, f(rop * 0.85)) for rx, rw, rcol, rop, _ in REFLECTION_COLS))
    for ry, rop in ((194, 0.30), (200, 0.22), (207, 0.18), (213, 0.14)):
        parts.append('<line x1="0" y1="%d" x2="%d" y2="%d" stroke="#020813" stroke-width="1.3" opacity="%s"/>' % (ry, HERO_W, ry, f(rop)))
    parts.append('<rect x="0" y="%d" width="%d" height="2" fill="url(#horizonLine)"/>' % (water_y - 1, HERO_W))

    parts.append('<ellipse cx="480" cy="90" rx="355" ry="82" fill="url(#titleVeil)"/>')
    parts.append(tx(480, 68, "@nullnoob", size=48, fill=TXT_WHITE, weight=800, anchor="middle", ls="1.5"))
    parts.append('<text x="480" y="96" font-family="%s" font-size="13.5" font-weight="800" text-anchor="middle" letter-spacing="3"><tspan fill="%s">CYBER</tspan><tspan fill="#6d93ba">  &#183;  </tspan><tspan fill="%s">FINANCE</tspan><tspan fill="#6d93ba">  &#183;  </tspan><tspan fill="%s">CRYPTO</tspan></text>' % (SANS, CYAN, EMERALD_BRIGHT, AMBER_BRIGHT))
    parts.append('<rect x="242" y="106" width="476" height="22" rx="11" fill="#030d1e" fill-opacity="0.82"/>')
    parts.append(tx(480, 121.5, "Open public data · AI-agent tools · Clarity for a brighter future", size=13, fill="#e0f2fe", weight=600, anchor="middle"))

    pill_w, pill_h = 264, 26
    px, py = (HERO_W - pill_w) / 2, 136
    parts.append('<rect x="%s" y="%s" width="%d" height="%d" rx="13" fill="url(#pillBg)" stroke="#2c6db0" stroke-width="1"/>' % (f(px), f(py), pill_w, pill_h))
    parts.append('<circle cx="%s" cy="%s" r="4" fill="%s"/>' % (f(px + 18), f(py + 13), EMERALD_BRIGHT))
    parts.append(tx(px + 30, py + 17, "LIVE PUBLIC DATA  ·  %d MCP TOOLS" % total_mcp, size=10.5, fill="#e0f2fe", weight=700, ls="0.8"))

    return wrap_svg(HERO_W, HERO_H, "@nullnoob - Cyber, Finance and Crypto Simplified", "Crisp deep-navy illuminated city skyline reflecting on dark water with live public data summary.", defs, "\n".join(parts), state)


def _card_bg_defs(cid: str, accent: str, accent2: str, px: float) -> str:
    return (
        '<linearGradient id="bg_%s" x1="0" y1="0" x2="0" y2="1"><stop offset="0%%" stop-color="#030f20"/><stop offset="50%%" stop-color="#05172d"/><stop offset="100%%" stop-color="#020c1a"/></linearGradient>\n'
        '<linearGradient id="glass_%s" x1="0" y1="0" x2="0" y2="1"><stop offset="0%%" stop-color="#081b33" stop-opacity="0.94"/><stop offset="100%%" stop-color="#041122" stop-opacity="0.96"/></linearGradient>\n'
        '<linearGradient id="topBar_%s" x1="0" y1="0" x2="1" y2="0"><stop offset="0%%" stop-color="%s" stop-opacity="0.95"/><stop offset="55%%" stop-color="%s" stop-opacity="0.85"/><stop offset="100%%" stop-color="%s" stop-opacity="0.25"/></linearGradient>\n'
        '<linearGradient id="btn_%s" x1="0" y1="0" x2="1" y2="0"><stop offset="0%%" stop-color="%s" stop-opacity="0.20"/><stop offset="100%%" stop-color="%s" stop-opacity="0.08"/></linearGradient>\n'
        '<linearGradient id="sparkFill_%s" x1="0" y1="0" x2="0" y2="1"><stop offset="0%%" stop-color="%s" stop-opacity="0.34"/><stop offset="100%%" stop-color="%s" stop-opacity="0.02"/></linearGradient>\n'
        '<clipPath id="clip_%s"><rect x="%s" y="10" width="309" height="336" rx="10"/></clipPath>'
        % (cid, cid, cid, accent, accent2, accent2, cid, accent, accent2, cid, accent, accent, cid, f(px))
    )


def _card_shell(cid: str, px: float, accent: str, accent2: str, title: str, subtitle: str, cached: bool, refl_seed: int) -> tuple[str, str]:
    defs = _card_bg_defs(cid, accent, accent2, px)
    rng = random.Random(refl_seed)
    p = ['<rect width="%d" height="%d" fill="url(#bg_%s)"/>' % (CARD_W, CARD_H, cid)]
    for _ in range(9):
        rx, rw = rng.uniform(4, CARD_W - 22), rng.uniform(6, 22)
        rc = accent if rng.random() < 0.3 else ("#38bdf8" if rng.random() < 0.6 else "#60a5fa")
        p.append('<rect x="%s" y="0" width="%s" height="%d" fill="%s" opacity="%s"/>' % (f(rx), f(rw), CARD_H, rc, f(rng.uniform(0.05, 0.13))))
    p.append('<rect x="%s" y="10" width="309" height="336" rx="10" fill="url(#glass_%s)" stroke="%s" stroke-width="1"/>' % (f(px), cid, BORDER_GLASS))
    p.append('<rect x="%s" y="10" width="309" height="3.5" fill="url(#topBar_%s)" clip-path="url(#clip_%s)"/>' % (f(px), cid, cid))
    lx, rx_end = px + 16, px + 293
    p.append('<circle cx="%s" cy="34" r="4" fill="%s"/>' % (f(lx + 3), accent))
    p.append(tx(lx + 13, 39, title, size=15.5, fill=TXT_WHITE, weight=800, ls="0.3"))
    badge_txt = "CACHED" if cached else "LIVE"
    badge_col = AMBER_BRIGHT if cached else EMERALD_BRIGHT
    bw = 50 if cached else 40
    p.append('<rect x="%s" y="25" width="%d" height="18" rx="9" fill="#041528" stroke="%s" stroke-opacity="0.6" stroke-width="0.9"/>' % (f(rx_end - bw), bw, badge_col))
    p.append(tx(rx_end - bw / 2, 37.2, badge_txt, size=8.5, fill=badge_col, weight=800, anchor="middle", ls="0.7"))
    p.append(tx(lx, 56, subtitle, size=11, fill=TXT_MUTED, weight=500))
    p.append('<line x1="%s" y1="65" x2="%s" y2="65" stroke="%s" stroke-width="1"/>' % (f(lx), f(rx_end), BORDER_INNER))
    return defs, "\n".join(p)


def _card_footer(px: float, cid: str, accent: str, mcp_n: int, right_tags: str, btn_text: str, btn_text_col: str) -> str:
    lx, rx_end = px + 16, px + 293
    return "\n".join([
        '<line x1="%s" y1="274" x2="%s" y2="274" stroke="%s" stroke-width="1"/>' % (f(lx), f(rx_end), BORDER_INNER),
        '<text x="%s" y="294" font-family="%s" font-size="11.5" font-weight="500" fill="%s"><tspan font-size="14" font-weight="800" fill="%s">%d</tspan>  live MCP tools</text>' % (f(lx), SANS, TXT_PRIMARY, accent, mcp_n),
        tx(rx_end, 293.5, right_tags, size=10, fill=TXT_MUTED, weight=600, anchor="end"),
        '<rect x="%s" y="305" width="277" height="31" rx="7" fill="url(#btn_%s)" stroke="%s" stroke-opacity="0.58" stroke-width="1"/>' % (f(lx), cid, accent),
        tx(lx + 138.5, 324.5, btn_text, size=11.2, fill=btn_text_col, weight=700, anchor="middle"),
    ])


def render_cyber(kev: dict | None, mcp_n: int, state: dict) -> str:
    px = 6.0
    lx, rx_end = px + 16, px + 293
    defs, shell = _card_shell("cyber", px, CYAN, "#0284c7", "CYBER SIMPLIFIED", "CISA Known Exploited Vulnerabilities", bool((kev or {}).get("cached")), 101)
    parts = [shell]
    if kev:
        parts.append('<rect x="%s" y="73" width="277" height="38" rx="7" fill="#051a33" stroke="#18426b" stroke-width="0.9"/>' % f(lx))
        parts.append(tx(lx + 12, 87, "CATALOG VERSION", size=8.5, fill=TXT_DIM, weight=700, ls="0.8"))
        parts.append(tx(lx + 12, 103, kev.get("version", "-"), size=13, fill=TXT_PRIMARY, weight=700, family=MONO))
        cnt_str = "{:,}".format(kev["count"])
        parts.append(tx(rx_end - 12, 99, cnt_str, size=21, fill=CYAN_BRIGHT, weight=800, anchor="end"))
        parts.append(tx(rx_end - 12 - est_width(cnt_str, 21, 800) - 5, 97, "entries", size=10, fill=TXT_MUTED, weight=600, anchor="end"))
        parts.append(tx(lx, 126, "LATEST ADDITIONS", size=9, fill=CYAN, weight=800, ls="0.9"))
        parts.append(tx(rx_end, 126, "ADDED", size=9, fill=TXT_DIM, weight=700, anchor="end", ls="0.9"))
        for i, row in enumerate((kev.get("rows") or [])[:4]):
            ry = 144 + i * 33
            if i > 0:
                parts.append('<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#0f2c4a" stroke-width="0.8"/>' % (f(lx), f(ry - 14), f(rx_end), f(ry - 14)))
            parts.append(tx(lx, ry, row["cve"], size=11.6, fill=CYAN_BRIGHT, weight=700, family=MONO))
            parts.append(tx(rx_end, ry, fmt_date(row.get("added", "")), size=10, fill=TXT_MUTED, weight=500, anchor="end"))
            t_raw, v_raw = row.get("title", ""), row.get("vendor", "")
            full_t = (v_raw + " - " + t_raw) if (v_raw and not t_raw.lower().startswith(v_raw.lower())) else t_raw
            parts.append(tx(lx, ry + 14, fit_px(full_t, 274, 10.6, 500), size=10.6, fill=TXT_LIGHT, weight=500))
    else:
        parts.append(tx(lx + 138, 175, "CISA KEV feed temporarily unavailable", size=12, fill=TXT_MUTED, anchor="middle"))
    parts.append(_card_footer(px, "cyber", CYAN, mcp_n, "KEV · ICS · CVE", "Explore getcybersimplified.com  →", "#e0f2fe"))
    return wrap_svg(CARD_W, CARD_H, "Cyber Simplified: CISA KEV and %d live MCP tools" % mcp_n, "Latest CISA Known Exploited Vulnerabilities and Cyber Simplified MCP server stats.", defs, "\n".join(parts), state)


def _vix_regime(val: float) -> tuple[str, str]:
    if val < 15:
        return "Low volatility", EMERALD_BRIGHT
    if val < 22:
        return "Normal volatility", EMERALD_BRIGHT
    if val < 30:
        return "Elevated volatility", AMBER_BRIGHT
    return "High fear regime", BEACON_RED


def render_finance(sec: dict | None, vix: dict | None, mcp_n: int, state: dict) -> str:
    px = 5.5
    lx, rx_end = px + 16, px + 293
    defs, shell = _card_shell("fin", px, EMERALD, "#059669", "FINANCE SIMPLIFIED", "SEC Form 4 insider buys · Equity mood", bool((sec or {}).get("cached") or (vix or {}).get("cached")), 202)
    parts = [shell]
    parts.append(tx(lx, 80, "LATEST SEC FORM 4 BUYS", size=9, fill=EMERALD_BRIGHT, weight=800, ls="0.9"))
    parts.append(tx(rx_end, 80, "FILED", size=9, fill=TXT_DIM, weight=700, anchor="end", ls="0.9"))
    if sec:
        for i, item in enumerate((sec.get("items") or [])[:3]):
            ry = 98 + i * 32
            if i > 0:
                parts.append('<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#0f2c4a" stroke-width="0.8"/>' % (f(lx), f(ry - 13), f(rx_end), f(ry - 13)))
            ticker = item.get("ticker") or "-"
            tw = max(36, est_width(ticker, 10, 800) + 12)
            parts.append('<rect x="%s" y="%s" width="%s" height="17" rx="4" fill="#062922" stroke="#10b981" stroke-opacity="0.55" stroke-width="0.8"/>' % (f(lx), f(ry - 12.5), f(tw)))
            parts.append(tx(lx + tw / 2, ry - 0.8, ticker, size=9.8, fill=EMERALD_BRIGHT, weight=800, anchor="middle"))
            date_txt = fmt_date(item.get("date", ""))
            sh_txt = compact_shares(item.get("shares", ""))
            suffix = (" · %s sh" % sh_txt) if sh_txt else ""
            max_line_px = 277 - tw - 8 - est_width(date_txt, 10, 500) - 8
            line1 = fit_line_keep_suffix(item.get("who", "Insider"), suffix, max_line_px, 11.2, 600)
            parts.append(tx(lx + tw + 8, ry - 0.5, line1, size=11.2, fill=TXT_WHITE, weight=600))
            parts.append(tx(rx_end, ry - 0.5, date_txt, size=10, fill=TXT_MUTED, weight=500, anchor="end"))
            parts.append(tx(lx + tw + 8, ry + 12.5, "Form 4 · Open-market purchase (code P)", size=9.6, fill=TXT_MUTED, weight=500))
    else:
        parts.append(tx(lx + 138, 128, "SEC Form 4 feed temporarily unavailable", size=11.5, fill=TXT_MUTED, anchor="middle"))
    parts.append('<line x1="%s" y1="184" x2="%s" y2="184" stroke="%s" stroke-width="1"/>' % (f(lx), f(rx_end), BORDER_INNER))
    parts.append(tx(lx, 200, "EQUITY MOOD · VIX PROXY", size=9, fill=EMERALD_BRIGHT, weight=800, ls="0.9"))
    if vix:
        parts.append(tx(rx_end, 200, fmt_date(vix.get("date", "")), size=10, fill=TXT_MUTED, weight=500, anchor="end"))
        val = float(vix["value"])
        regime, reg_col = _vix_regime(val)
        gcx, gcy, gr = lx + 49, 250, 38
        parts.append('<path d="%s" stroke="#0f2d4a" stroke-width="7" fill="none" stroke-linecap="round"/>' % arc(gcx, gcy, gr, 180, 360))
        parts.append('<path d="%s" stroke="%s" stroke-width="7" fill="none" stroke-linecap="butt"/>' % (arc(gcx, gcy, gr, 180, 252), EMERALD))
        parts.append('<path d="%s" stroke="%s" stroke-width="7" fill="none" stroke-linecap="butt"/>' % (arc(gcx, gcy, gr, 252, 312), AMBER))
        parts.append('<path d="%s" stroke="%s" stroke-width="7" fill="none" stroke-linecap="butt"/>' % (arc(gcx, gcy, gr, 312, 360), BEACON_RED))
        ndeg = 180.0 + max(0.0, min(1.0, (val - 10.0) / 30.0)) * 180.0
        nx0, ny0 = polar(gcx, gcy, gr - 6.5, ndeg)
        nx1, ny1 = polar(gcx, gcy, gr + 6.5, ndeg)
        parts.append('<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="%s" stroke-width="2.6" stroke-linecap="round"/>' % (f(nx0), f(ny0), f(nx1), f(ny1), TXT_WHITE))
        mx, my = polar(gcx, gcy, gr, ndeg)
        parts.append('<circle cx="%s" cy="%s" r="4.6" fill="%s" stroke="#041122" stroke-width="1.6"/>' % (f(mx), f(my), TXT_WHITE))
        parts.append(tx(gcx, gcy - 5, "%.2f" % val, size=17.5, fill=TXT_WHITE, weight=800, anchor="middle"))
        parts.append(tx(gcx, gcy + 12, "VIX close", size=9.5, fill=TXT_MUTED, weight=600, anchor="middle"))
        sx0, sy0, sw, sh = lx + 114, 217, 162, 35
        parts.append(tx(sx0, 214, regime, size=11.5, fill=reg_col, weight=700))
        hist = [float(v) for _, v in (vix.get("history") or [])]
        if len(hist) >= 2:
            lo, hi = min(hist), max(hist)
            span = max(hi - lo, 0.5)
            pts = [(sx0 + (i / (len(hist) - 1)) * sw, sy0 + sh - ((v - lo) / span) * (sh - 4) - 2) for i, v in enumerate(hist)]
            line_d = "M" + "L".join("%s %s" % (f(x), f(y)) for x, y in pts)
            area_d = line_d + "L%s %sL%s %sZ" % (f(sx0 + sw), f(sy0 + sh), f(sx0), f(sy0 + sh))
            parts.append('<path d="%s" fill="url(#sparkFill_fin)"/>' % area_d)
            parts.append('<path d="%s" stroke="%s" stroke-width="2" fill="none" stroke-linejoin="round" stroke-linecap="round"/>' % (line_d, EMERALD_BRIGHT))
            parts.append('<circle cx="%s" cy="%s" r="3" fill="%s" stroke="#041122" stroke-width="1"/>' % (f(pts[-1][0]), f(pts[-1][1]), EMERALD_BRIGHT))
        prev_v = vix.get("prev")
        parts.append(tx(sx0, 264, ("30 trading days · %+.2f d/d" % (val - float(prev_v))) if prev_v is not None else "30 trading days · FRED VIXCLS", size=9.6, fill=TXT_MUTED, weight=500))
    else:
        parts.append(tx(lx + 138, 236, "VIX data temporarily unavailable", size=11.5, fill=TXT_MUTED, anchor="middle"))
    parts.append(_card_footer(px, "fin", EMERALD, mcp_n, "Form 4 · 13F · VIX", "Explore getfinancesimplified.com  →", "#d1fae5"))
    return wrap_svg(CARD_W, CARD_H, "Finance Simplified: SEC Form 4, VIX and %d live MCP tools" % mcp_n, "Latest SEC Form 4 insider buys and Cboe VIX via FRED.", defs, "\n".join(parts), state)


def _fng_color(val: int) -> str:
    if val < 25:
        return BEACON_RED
    if val < 45:
        return BEACON_WARM
    if val < 55:
        return AMBER_BRIGHT
    if val < 75:
        return EMERALD_BRIGHT
    return EMERALD


def render_crypto(fng: dict | None, prices: dict | None, mcp_n: int, state: dict) -> str:
    px = 5.0
    lx, rx_end = px + 16, px + 293
    defs, shell = _card_shell("crypto", px, AMBER, SKY_ETH, "CRYPTO SIMPLIFIED", "Crypto mood · BTC & ETH spot", bool((fng or {}).get("cached") or (prices or {}).get("cached")), 303)
    parts = [shell]
    parts.append(tx(lx, 80, "CRYPTO FEAR & GREED INDEX", size=9, fill=AMBER_BRIGHT, weight=800, ls="0.9"))
    if fng:
        parts.append(tx(rx_end, 80, fmt_date(fng.get("date", "")), size=10, fill=TXT_MUTED, weight=500, anchor="end"))
        val = int(fng["value"])
        vcol = _fng_color(val)
        gcx, gcy, gr = lx + 60, 146, 46
        parts.append('<path d="%s" stroke="#0f2d4a" stroke-width="8.5" fill="none" stroke-linecap="round"/>' % arc(gcx, gcy, gr, 180, 360))
        parts.append('<path d="%s" stroke="#ef4444" stroke-width="8.5" fill="none"/>' % arc(gcx, gcy, gr, 180, 225))
        parts.append('<path d="%s" stroke="#f97316" stroke-width="8.5" fill="none"/>' % arc(gcx, gcy, gr, 225, 261))
        parts.append('<path d="%s" stroke="#f59e0b" stroke-width="8.5" fill="none"/>' % arc(gcx, gcy, gr, 261, 297))
        parts.append('<path d="%s" stroke="#84cc16" stroke-width="8.5" fill="none"/>' % arc(gcx, gcy, gr, 297, 330))
        parts.append('<path d="%s" stroke="#10b981" stroke-width="8.5" fill="none"/>' % arc(gcx, gcy, gr, 330, 360))
        ndeg = 180.0 + (val / 100.0) * 180.0
        nx0, ny0 = polar(gcx, gcy, gr - 7.5, ndeg)
        nx1, ny1 = polar(gcx, gcy, gr + 7.5, ndeg)
        parts.append('<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="%s" stroke-width="2.8" stroke-linecap="round"/>' % (f(nx0), f(ny0), f(nx1), f(ny1), TXT_WHITE))
        mx, my = polar(gcx, gcy, gr, ndeg)
        parts.append('<circle cx="%s" cy="%s" r="5" fill="%s" stroke="#041122" stroke-width="1.6"/>' % (f(mx), f(my), TXT_WHITE))
        parts.append(tx(gcx, gcy - 5, str(val), size=26, fill=TXT_WHITE, weight=800, anchor="middle"))
        parts.append(tx(gcx, gcy + 15, fng.get("label", ""), size=11.5, fill=vcol, weight=800, anchor="middle"))
        sx0, sy0, sw, sh = lx + 132, 107, 142, 42
        parts.append(tx(sx0, 102, "LAST 8 DAYS", size=8.8, fill=TXT_DIM, weight=700, ls="0.8"))
        hist = [int(h["value"]) for h in (fng.get("history") or [])]
        if len(hist) >= 2:
            lo, hi = min(hist), max(hist)
            span = max(hi - lo, 6)
            pts = [(sx0 + (i / (len(hist) - 1)) * sw, sy0 + sh - ((v - lo) / span) * (sh - 6) - 3) for i, v in enumerate(hist)]
            line_d = "M" + "L".join("%s %s" % (f(x), f(y)) for x, y in pts)
            area_d = line_d + "L%s %sL%s %sZ" % (f(sx0 + sw), f(sy0 + sh), f(sx0), f(sy0 + sh))
            parts.append('<path d="%s" fill="url(#sparkFill_crypto)"/>' % area_d)
            parts.append('<path d="%s" stroke="%s" stroke-width="2.2" fill="none" stroke-linejoin="round" stroke-linecap="round"/>' % (line_d, AMBER_BRIGHT))
            parts.append('<circle cx="%s" cy="%s" r="3.2" fill="%s" stroke="#041122" stroke-width="1"/>' % (f(pts[-1][0]), f(pts[-1][1]), AMBER_BRIGHT))
            diff = hist[-1] - hist[0]
            dcol = EMERALD_BRIGHT if diff > 0 else (BEACON_RED if diff < 0 else TXT_MUTED)
            parts.append(tx(sx0, 165, "%+d vs 7 days ago" % diff, size=10.2, fill=dcol, weight=700))
        parts.append(tx(sx0, 179, "Source: Alternative.me", size=9.2, fill=TXT_DIM, weight=500))
    else:
        parts.append(tx(lx + 138, 132, "Fear & Greed feed unavailable", size=11.5, fill=TXT_MUTED, anchor="middle"))
    parts.append('<line x1="%s" y1="194" x2="%s" y2="194" stroke="%s" stroke-width="1"/>' % (f(lx), f(rx_end), BORDER_INNER))
    parts.append(tx(lx, 210, "SPOT PRICES · COINBASE", size=9, fill=SKY_ETH, weight=800, ls="0.9"))
    fmt_usd = chr(36) + "{:,.0f}"
    btc_str = fmt_usd.format(float(prices["btc"])) if prices else "-"
    eth_str = fmt_usd.format(float(prices["eth"])) if prices else "-"
    tile_w = 133
    parts.append('<rect x="%s" y="216" width="%d" height="50" rx="7" fill="#061930" stroke="#1e4975" stroke-width="0.9"/>' % (f(lx), tile_w))
    parts.append('<rect x="%s" y="216" width="%d" height="2.8" rx="1" fill="%s"/>' % (f(lx), tile_w, AMBER))
    parts.append('<rect x="%s" y="228" width="32" height="15.5" rx="4" fill="#2b1e06" stroke="#f59e0b" stroke-opacity="0.75" stroke-width="0.7"/>' % f(lx + 9))
    parts.append(tx(lx + 25, 239.2, "BTC", size=9.2, fill=AMBER_BRIGHT, weight=800, anchor="middle"))
    parts.append(tx(lx + 123, 248, btc_str, size=16.8, fill=TXT_WHITE, weight=800, anchor="end"))
    parts.append(tx(lx + 10, 258, "Bitcoin", size=9, fill=TXT_MUTED, weight=600))
    ex = lx + tile_w + 11
    parts.append('<rect x="%s" y="216" width="%d" height="50" rx="7" fill="#061930" stroke="#1e4975" stroke-width="0.9"/>' % (f(ex), tile_w))
    parts.append('<rect x="%s" y="216" width="%d" height="2.8" rx="1" fill="%s"/>' % (f(ex), tile_w, CYAN))
    parts.append('<rect x="%s" y="228" width="32" height="15.5" rx="4" fill="#08243b" stroke="#38bdf8" stroke-opacity="0.75" stroke-width="0.7"/>' % f(ex + 9))
    parts.append(tx(ex + 25, 239.2, "ETH", size=9.2, fill=CYAN_BRIGHT, weight=800, anchor="middle"))
    parts.append(tx(ex + 123, 248, eth_str, size=16.8, fill=TXT_WHITE, weight=800, anchor="end"))
    parts.append(tx(ex + 10, 258, "Ethereum", size=9, fill=TXT_MUTED, weight=600))
    parts.append(_card_footer(px, "crypto", AMBER, mcp_n, "Spot · Sentiment", "Explore getcryptosimplified.com  →", "#fef3c7"))
    return wrap_svg(CARD_W, CARD_H, "Crypto Simplified: Fear and Greed, BTC/ETH and %d live MCP tools" % mcp_n, "Crypto Fear and Greed Index and live Coinbase BTC and ETH spot prices.", defs, "\n".join(parts), state)


def render_footer(mcp: dict, total_mcp: int, stamp_date: str, state: dict) -> str:
    defs = """
<linearGradient id="waterFoot" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0%" stop-color="#04152a"/>
  <stop offset="35%" stop-color="#031124"/>
  <stop offset="100%" stop-color="#010710"/>
</linearGradient>
<linearGradient id="footBar" x1="0" y1="0" x2="1" y2="0">
  <stop offset="0%" stop-color="#05182f" stop-opacity="0.88"/>
  <stop offset="50%" stop-color="#071e38" stop-opacity="0.90"/>
  <stop offset="100%" stop-color="#05182f" stop-opacity="0.88"/>
</linearGradient>
<linearGradient id="colFade" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0%" stop-color="#ffffff" stop-opacity="1.0"/>
  <stop offset="58%" stop-color="#ffffff" stop-opacity="0.58"/>
  <stop offset="100%" stop-color="#ffffff" stop-opacity="0.14"/>
</linearGradient>
<mask id="reflMask"><rect width="960" height="116" fill="url(#colFade)"/></mask>
"""
    parts = ['<rect width="%d" height="%d" fill="url(#waterFoot)"/>' % (FOOT_W, FOOT_H)]
    parts.append('<g mask="url(#reflMask)">' + "".join('<rect x="%s" y="0" width="%s" height="%s" fill="%s" opacity="%s"/>' % (f(rx), f(rw), f(24 + frac * 90), rcol, f(rop)) for rx, rw, rcol, rop, frac in REFLECTION_COLS) + "</g>")
    for ry, rop in ((8, 0.25), (18, 0.22), (30, 0.20), (44, 0.18), (60, 0.20), (76, 0.26), (90, 0.30), (104, 0.34)):
        parts.append('<line x1="0" y1="%d" x2="%d" y2="%d" stroke="#020813" stroke-width="1.3" opacity="%s"/>' % (ry, FOOT_W, ry, f(rop)))
    parts.append('<rect x="6" y="8" width="948" height="58" rx="10" fill="url(#footBar)" stroke="%s" stroke-width="1"/>' % BORDER_GLASS)
    for x, col, name, sub in [(30, CYAN, "Cyber Simplified", "%d live MCP tools" % mcp["cyber"]), (194, EMERALD_BRIGHT, "Finance Simplified", "%d live MCP tools" % mcp["finance"]), (362, AMBER_BRIGHT, "Crypto Simplified", "%d live MCP tools" % mcp["crypto"])]:
        parts.append('<circle cx="%s" cy="31" r="4" fill="%s"/>' % (f(x), col))
        parts.append(tx(x + 12, 35, name, size=12.8, fill=TXT_WHITE, weight=700))
        parts.append(tx(x + 12, 51, sub, size=10.2, fill=TXT_MUTED, weight=500))
    parts.append('<line x1="532" y1="20" x2="532" y2="54" stroke="#1e4b7a" stroke-width="1"/>')
    parts.append(tx(584, 46, str(total_mcp), size=24, fill=TXT_WHITE, weight=800, anchor="end"))
    parts.append(tx(595, 34, "live MCP tools", size=11.5, fill=TXT_WHITE, weight=700))
    parts.append(tx(595, 49, "across the trilogy", size=10, fill=TXT_MUTED, weight=500))
    parts.append('<line x1="726" y1="20" x2="726" y2="54" stroke="#1e4b7a" stroke-width="1"/>')
    parts.append(tx(750, 34, "IT & OT Security Consulting", size=12, fill=CYAN_BRIGHT, weight=700))
    parts.append(tx(750, 50, "getcybersimplified.com/consulting", size=10.2, fill=TXT_MUTED, weight=500))
    parts.append(tx(480, 86, "Sources: CISA KEV catalog · SEC Form 4 via Finance Simplified · Cboe Volatility Index: VIX (VIXCLS) via FRED · Crypto Fear & Greed: Alternative.me · Spot: Coinbase", size=9.2, fill=TXT_MUTED, weight=500, anchor="middle"))
    parts.append(tx(480, 102, "Updated %s · refreshed every 6 hours by GitHub Actions" % stamp_date, size=9.2, fill=TXT_DIM, weight=500, anchor="middle"))
    return wrap_svg(FOOT_W, FOOT_H, "The Simplified trilogy summary and water skyline reflections", "Cyber, Finance and Crypto Simplified summary bar with live MCP tool counts and data sources.", defs, "\n".join(parts), state)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate v3 skyline-reflection profile dashboard SVGs.")
    ap.add_argument("--root", default=".", help="Repository root directory")
    args = ap.parse_args()
    out_dir = os.path.join(args.root, "assets")
    os.makedirs(out_dir, exist_ok=True)
    panel_paths = [os.path.join(out_dir, n) for n in ("profile-hero.svg", "panel-cyber.svg", "panel-finance.svg", "panel-crypto.svg", "panel-footer.svg")]
    prev = load_previous(panel_paths)
    status: list[str] = []
    kev = resolve("kev", get_kev, prev, status)
    sec = resolve("sec", get_sec, prev, status)
    vix = resolve("vix", get_vix, prev, status)
    fng = resolve("fng", get_fng, prev, status)
    prices = resolve("prices", get_prices, prev, status)
    mcp_raw = resolve("mcp", get_mcp, prev, status)
    mcp = mcp_counts(mcp_raw, prev)
    total_mcp = mcp["cyber"] + mcp["finance"] + mcp["crypto"]
    now_est = dt.datetime.now(dt.timezone(dt.timedelta(hours=-5)))
    stamp_date = now_est.strftime("%b %d, %Y").replace(" 0", " ")
    state = {"v": VERSION, "kev": kev, "sec": sec, "vix": vix, "fng": fng, "prices": prices, "mcp": mcp_raw or mcp}
    outputs = {
        "profile-hero.svg": render_hero(mcp, total_mcp, state),
        "panel-cyber.svg": render_cyber(kev, mcp["cyber"], state),
        "panel-finance.svg": render_finance(sec, vix, mcp["finance"], state),
        "panel-crypto.svg": render_crypto(fng, prices, mcp["crypto"], state),
        "panel-footer.svg": render_footer(mcp, total_mcp, stamp_date, state),
    }
    wrote = 0
    for fname, content in outputs.items():
        path = os.path.join(out_dir, fname)
        old = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        if old != content:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(content)
            wrote += 1
        print("%s: %d bytes" % (fname, len(content.encode("utf-8"))))
    for line in status:
        print("feed:", line)
    print("mcp:", mcp, "total:", total_mcp, "updated_files:", wrote)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
