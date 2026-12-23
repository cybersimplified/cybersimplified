#!/usr/bin/env python3
"""Generate an animated dark-mode GitHub profile dashboard (dashboard.svg).

Pure Python 3 standard library only. No third-party packages, no JavaScript,
no external fonts or images inside the SVG.

Public feeds (each fetched once per run, polite User-Agent, short timeout):
  * CISA Known Exploited Vulnerabilities catalog (official US government JSON)
  * Alternative.me Crypto Fear & Greed Index (free public API, attribution required)
  * FRED VIXCLS, Cboe Volatility Index via FRED (Copyrighted: Citation Required)

If a feed fails, the last good values embedded in the previous dashboard.svg
(<metadata id="dashboard-state">) are reused and marked as cached. If there is
no previous value, that panel shows "unavailable".

Usage:
  python3 scripts/generate_dashboard.py [--out dashboard.svg]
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
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

VERSION = "1.0"
UA = "cybersimplified-profile-dashboard/%s (+https://github.com/cybersimplified/cybersimplified)" % VERSION
TIMEOUT = 20
MAX_BYTES = 8 * 1024 * 1024

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FNG_URL = "https://api.alternative.me/fng/?limit=8"
VIX_URL = "https://fred.stlouisfed.org/graph/fredgraph.csv?id=VIXCLS"

W, H = 1100, 640
KEV_ROWS = 5
TITLE_CHARS = 33
# Pixel-width budgets (conservative: sized for wide fallback fonts such as DejaVu Sans).
TITLE_PX = 208       # KEV vulnerability title column (px + 406 .. card right - 18)
VENDOR_PX = 160      # KEV vendor / product column (px + 236 .. px + 406 - 10)

# ---------------------------------------------------------------- utilities

def esc(value) -> str:
    """XML-escape any external string for safe use in text or attributes."""
    s = "" if value is None else str(value)
    s = "".join(ch for ch in s if ch in "\t\n" or ord(ch) >= 32)
    s = s.replace("\u2014", "-").replace("\u2013", "-")
    return escape(s, {'"': "&quot;", "'": "&#39;"})


def clean(value, limit: int) -> str:
    s = re.sub(r"\s+", " ", "" if value is None else str(value)).strip()
    if len(s) > limit:
        s = s[: max(1, limit - 1)].rstrip() + "\u2026"
    return s


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        if resp.status != 200:
            raise RuntimeError("HTTP %s" % resp.status)
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise RuntimeError("response too large")
    return data


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def fmt_date(iso: str) -> str:
    try:
        return dt.date.fromisoformat(iso).strftime("%b %d")
    except Exception:
        return iso

_NARROW = set(" iljtfIr.,:;'!|/\\")
_WIDE = set("mwMW@%")


def est_width(s: str, size: float, weight: int = 400, mono: bool = False) -> float:
    """Conservative text width estimate in px (no font metrics in the stdlib).

    Calibrated above DejaVu Sans / DejaVu Sans Mono advances, so truncation stays
    safe when a viewer lacks Inter / Segoe UI and falls back to wider fonts.
    """
    if mono:
        return len(s) * size * 0.64
    em = 0.0
    for ch in s:
        if ch in _NARROW:
            em += 0.36
        elif ch in _WIDE:
            em += 1.0
        elif ch.isdigit():
            em += 0.66
        elif ch.isupper():
            em += 0.80
        elif ord(ch) > 0x2000:
            em += 0.9
        else:
            em += 0.64
    return em * size * (1.06 if weight >= 600 else 1.0)


def fit_px(value, max_px: float, size: float, weight: int = 400, limit: int = 60) -> str:
    """Collapse whitespace and truncate with an ellipsis so the text fits max_px."""
    s = clean(value, limit)
    if est_width(s, size, weight) <= max_px:
        return s
    base = s.rstrip("\u2026").rstrip()
    while base and est_width(base + "\u2026", size, weight) > max_px:
        base = base[:-1].rstrip()
    return base + "\u2026"


def wrap_px(value, max_px: float, size: float, weight: int = 400, max_lines: int = 2) -> list:
    """Word-wrap into at most max_lines lines that each fit max_px (last line ellipsized)."""
    words = clean(value, 160).split(" ")
    lines, cur, i = [], "", 0
    while i < len(words):
        wd = words[i]
        cand = (cur + " " + wd).strip()
        if est_width(cand, size, weight) <= max_px:
            cur = cand
            i += 1
            continue
        if not cur:
            cur = fit_px(wd, max_px, size, weight)
            i += 1
        lines.append(cur)
        cur = ""
        if len(lines) == max_lines:
            break
    if cur:
        lines.append(cur)
    if i < len(words) and lines:
        lines[-1] = fit_px(lines[-1].rstrip("\u2026") + " " + " ".join(words[i:]), max_px, size, weight, 200)
    return [ln for ln in lines if ln] or [""]

# ---------------------------------------------------------------- feeds

def get_kev() -> dict:
    d = json.loads(fetch(KEV_URL).decode("utf-8"))
    vulns = d.get("vulnerabilities") or []
    if not vulns:
        raise ValueError("KEV catalog empty")
    rows = sorted(vulns, key=lambda v: (str(v.get("dateAdded", "")), str(v.get("cveID", ""))), reverse=True)
    out = []
    for v in rows[:KEV_ROWS]:
        cve = str(v.get("cveID", ""))
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            cve = clean(cve, 20)
        vendor = clean(v.get("vendorProject", ""), 40)
        product = clean(v.get("product", ""), 40)
        name = clean(v.get("vulnerabilityName", ""), 160)
        # Short title: drop the vendor prefix and the trailing " Vulnerability".
        short = name
        if vendor and short.lower().startswith(vendor.lower() + " "):
            short = short[len(vendor) + 1:]
        if short.lower().endswith(" vulnerability"):
            short = short[: -len(" vulnerability")]
        short = short or name
        out.append({
            "cve": cve,
            "vendor": vendor,
            "product": product,
            "title": clean(short, 60),
            "added": clean(v.get("dateAdded", ""), 10),
            "ransom": clean(v.get("knownRansomwareCampaignUse", ""), 10),
        })
    return {
        "rows": out,
        "count": int(d.get("count") or len(vulns)),
        "version": clean(d.get("catalogVersion", ""), 20),
        "released": clean(d.get("dateReleased", ""), 32),
        "fetched": utc_now().isoformat(),
        "cached": False,
    }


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
        hist.append({"value": val, "label": clean(item.get("value_classification", ""), 20),
                     "date": dt.datetime.fromtimestamp(ts, dt.timezone.utc).date().isoformat()})
    hist.reverse()  # oldest first
    return {"history": hist, "value": hist[-1]["value"], "label": hist[-1]["label"],
            "date": hist[-1]["date"], "fetched": utc_now().isoformat(), "cached": False}


def get_vix() -> dict:
    text = fetch(VIX_URL).decode("utf-8", "replace")
    rows = list(csv.reader(io.StringIO(text)))
    obs = []
    for r in rows[1:]:
        if len(r) < 2:
            continue
        try:
            obs.append((dt.date.fromisoformat(r[0].strip()).isoformat(), float(r[1])))
        except ValueError:
            continue  # holidays are "." in FRED CSV
    if not obs:
        raise ValueError("VIX empty")
    obs = obs[-30:]
    return {"history": obs, "value": obs[-1][1], "date": obs[-1][0],
            "prev": obs[-2][1] if len(obs) > 1 else None,
            "fetched": utc_now().isoformat(), "cached": False}

# ---------------------------------------------------------------- state

def load_previous(path: str) -> dict:
    try:
        root = ET.parse(path).getroot()
        for el in root.iter():
            if el.tag.endswith("metadata") and el.get("id") == "dashboard-state":
                return json.loads(base64.b64decode((el.text or "").strip()).decode("utf-8"))
    except Exception:
        pass
    return {}


def resolve(name: str, fn, prev: dict, status: list) -> dict | None:
    try:
        data = fn()
        status.append("%s: live" % name)
        return data
    except Exception as e:  # network, parse, validation
        old = prev.get(name)
        if old:
            old = dict(old)
            old["cached"] = True
            status.append("%s: FAILED (%s); reused cached values from %s" % (name, e, old.get("fetched", "?")))
            return old
        status.append("%s: FAILED (%s); no cached values" % (name, e))
        return None

# ---------------------------------------------------------------- drawing helpers

SANS = "Inter, 'Segoe UI', -apple-system, 'Helvetica Neue', Arial, 'Liberation Sans', sans-serif"
MONO = "ui-monospace, 'SFMono-Regular', 'Cascadia Mono', Consolas, 'Liberation Mono', Menlo, monospace"


def text(x, y, s, size=14, fill="#e6edf3", weight=400, anchor="start", family=None, extra="") -> str:
    return ('<text x="%s" y="%s" font-family="%s" font-size="%s" font-weight="%s" fill="%s" '
            'text-anchor="%s"%s>%s</text>' % (x, y, family or SANS, size, weight, fill, anchor,
                                              (" " + extra) if extra else "", esc(s)))


def polar(cx, cy, r, deg):
    a = math.radians(deg)
    return cx + r * math.cos(a), cy - r * math.sin(a)


def arc(cx, cy, r, a0, a1) -> str:
    """Arc along the upper semicircle from angle a0 to a1 (degrees, 180 = left, 0 = right)."""
    x0, y0 = polar(cx, cy, r, a0)
    x1, y1 = polar(cx, cy, r, a1)
    large = 1 if abs(a0 - a1) > 180 else 0
    sweep = 1 if a1 < a0 else 0
    return "M%.2f %.2f A%.2f %.2f 0 %d %d %.2f %.2f" % (x0, y0, r, r, large, sweep, x1, y1)


def arc_len(r, a0, a1) -> float:
    return r * math.radians(abs(a0 - a1))


def gauge(cx, cy, r, frac, color, gid, segments=None) -> str:
    frac = max(0.0, min(1.0, frac))
    parts = []
    if segments:
        for a0, a1, col in segments:
            parts.append('<path d="%s" fill="none" stroke="%s" stroke-width="14" stroke-linecap="butt" opacity="0.28"/>'
                         % (arc(cx, cy, r, a0, a1), col))
    else:
        parts.append('<path d="%s" fill="none" stroke="#21262d" stroke-width="14" stroke-linecap="round"/>' % arc(cx, cy, r, 180, 0))
    if frac > 0.005:
        end = 180 - 180 * frac
        length = arc_len(r, 180, end)
        parts.append('<path d="%s" fill="none" stroke="%s" stroke-width="14" stroke-linecap="round" filter="url(#glow)" '
                     'stroke-dasharray="%.2f %.2f" stroke-dashoffset="0">'
                     '<animate attributeName="stroke-dashoffset" from="%.2f" to="0" dur="1.6s" begin="0.3s" '
                     'calcMode="spline" keySplines="0.2 0.8 0.2 1" fill="freeze"/></path>'
                     % (arc(cx, cy, r, 180, end), color, length, length + 2, length))
    return "".join(parts)


def sparkline(x, y, w, h, values, color) -> str:
    if len(values) < 2:
        return ""
    lo, hi = min(values), max(values)
    span = (hi - lo) or 1.0
    pts = []
    for i, v in enumerate(values):
        px = x + w * i / (len(values) - 1)
        py = y + h - (v - lo) / span * h
        pts.append((px, py))
    line = " ".join("%.1f,%.1f" % p for p in pts)
    area = "M%.1f %.1f L" % (pts[0][0], y + h) + " L".join("%.1f %.1f" % p for p in pts) + " L%.1f %.1f Z" % (pts[-1][0], y + h)
    lx, ly = pts[-1]
    return ('<path d="%s" fill="%s" opacity="0.12"/>'
            '<polyline points="%s" fill="none" stroke="%s" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>'
            '<circle cx="%.1f" cy="%.1f" r="3.5" fill="%s"/>' % (area, color, line, color, lx, ly, color))


def fng_color(v: int) -> str:
    if v <= 24: return "#f85149"
    if v <= 44: return "#f0883e"
    if v <= 55: return "#d29922"
    if v <= 74: return "#7ee787"
    return "#3fb950"


def vix_band(v: float):
    # Descriptive bands for a volatility proxy, not an official fear/greed scale.
    if v < 15: return "Low volatility", "#3fb950", 0
    if v < 20: return "Normal volatility", "#7ee787", 1
    if v < 30: return "Elevated volatility", "#d29922", 2
    return "High volatility", "#f85149", 3

# ---------------------------------------------------------------- SVG

def build_svg(state: dict) -> str:
    kev, fng, vix = state.get("kev"), state.get("fng"), state.get("vix")
    gen = dt.datetime.fromisoformat(state["generated"])
    gen_label = gen.strftime("%b %d, %Y %H:%M UTC")

    o = []
    o.append('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" '
             'width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-labelledby="dash-title dash-desc">' % (W, H, W, H))
    o.append('<title id="dash-title">NullNoob live dashboard: latest CISA KEV, crypto mood, equity volatility, and live platforms</title>')
    o.append('<desc id="dash-desc">Animated dashboard refreshed every 6 hours from the CISA KEV catalog, the Alternative.me Crypto Fear and Greed Index, and the Cboe VIX via FRED.</desc>')
    meta = base64.b64encode(json.dumps(state, separators=(",", ":")).encode("utf-8")).decode("ascii")
    o.append('<metadata id="dashboard-state">%s</metadata>' % meta)

    # defs
    o.append('<defs>')
    o.append('<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0d1117"/><stop offset="1" stop-color="#0b1420"/></linearGradient>')
    o.append('<linearGradient id="hdr" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#0f2a33"/><stop offset="0.55" stop-color="#0d1b2a"/><stop offset="1" stop-color="#141a33"/></linearGradient>')
    o.append('<linearGradient id="accent" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#2dd4bf"/><stop offset="0.5" stop-color="#38bdf8"/><stop offset="1" stop-color="#818cf8"/></linearGradient>')
    o.append('<linearGradient id="card" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#161b22"/><stop offset="1" stop-color="#11161d"/></linearGradient>')
    o.append('<linearGradient id="vixscale" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#3fb950"/><stop offset="0.35" stop-color="#d29922"/><stop offset="0.7" stop-color="#f0883e"/><stop offset="1" stop-color="#f85149"/></linearGradient>')
    o.append('<radialGradient id="halo"><stop offset="0" stop-color="#38bdf8" stop-opacity="0.22"/><stop offset="1" stop-color="#38bdf8" stop-opacity="0"/></radialGradient>')
    o.append('<filter id="glow" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>')
    o.append('<clipPath id="frame"><rect x="1" y="1" width="%d" height="%d" rx="18"/></clipPath>' % (W - 2, H - 2))
    o.append('<clipPath id="kevclip"><rect x="24" y="186" width="640" height="312"/></clipPath>')
    o.append('</defs>')

    o.append('<style><![CDATA['
             '@media (prefers-reduced-motion: reduce) { animate, animateTransform, animateMotion { display: none; } }'
             ']]></style>')

    o.append('<g clip-path="url(#frame)">')
    o.append('<rect width="%d" height="%d" fill="url(#bg)"/>' % (W, H))

    # ---------------- header
    o.append('<rect x="0" y="0" width="%d" height="112" fill="url(#hdr)"/>' % W)
    o.append('<circle cx="900" cy="40" r="170" fill="url(#halo)"/>')
    # network motif (right side)
    nodes = [(700, 30), (752, 74), (812, 26), (860, 82), (905, 40), (958, 78), (1004, 28), (1050, 70),
             (1078, 22), (770, 14), (930, 14), (1010, 98), (842, 104), (1090, 96)]
    edges = [(0, 1), (0, 2), (1, 2), (1, 4), (2, 4), (2, 3), (3, 4), (4, 5), (3, 5), (5, 6), (4, 6), (6, 7),
             (6, 8), (7, 8), (2, 9), (4, 10), (5, 11), (3, 12), (7, 13), (10, 6), (11, 7), (12, 1)]
    o.append('<g stroke="#38bdf8" stroke-opacity="0.22" stroke-width="1.2">')
    for a, b in edges:
        o.append('<line x1="%d" y1="%d" x2="%d" y2="%d"/>' % (nodes[a] + nodes[b]))
    o.append('</g>')
    # travelling pulses along a few edges
    pulses = [(0, 2, 4, 6, 8), (12, 3, 5, 7, 13), (9, 2, 3, 12)]
    for i, path in enumerate(pulses):
        d = "M" + " L".join("%d %d" % nodes[n] for n in path)
        o.append('<circle r="3" fill="#5eead4" filter="url(#glow)" opacity="0.9">'
                 '<animateMotion dur="%ss" begin="%ss" repeatCount="indefinite" path="%s"/>'
                 '<animate attributeName="opacity" values="0;0.95;0.95;0" keyTimes="0;0.1;0.9;1" dur="%ss" begin="%ss" repeatCount="indefinite"/>'
                 '</circle>' % (5 + i, i * 1.3, d, 5 + i, i * 1.3))
    for i, (x, y) in enumerate(nodes):
        o.append('<circle cx="%d" cy="%d" r="%s" fill="#7dd3fc" opacity="0.75">'
                 '<animate attributeName="opacity" values="0.35;0.95;0.35" dur="%ss" begin="%ss" repeatCount="indefinite"/>'
                 '</circle>' % (x, y, 2.6 if i % 3 else 3.4, 3 + (i % 4), (i * 0.37) % 3))
        if i % 3 == 0:
            o.append('<circle cx="%d" cy="%d" r="3.4" fill="none" stroke="#7dd3fc" stroke-width="1">'
                     '<animate attributeName="r" values="3.4;11" dur="3.2s" begin="%ss" repeatCount="indefinite"/>'
                     '<animate attributeName="opacity" values="0.6;0" dur="3.2s" begin="%ss" repeatCount="indefinite"/>'
                     '</circle>' % (x, y, (i * 0.5) % 3, (i * 0.5) % 3))

    o.append(text(36, 50, "NullNoob", 34, "#f0f6fc", 700, extra='letter-spacing="-0.5"'))
    o.append(text(37, 78, "AI Cybersecurity  \u00b7  OT/ICS Security  \u00b7  Systems Builder", 16, "#9fb3c8", 500))
    # live pill
    o.append('<rect x="36" y="88" width="0" height="0" fill="none"/>')
    o.append('<circle cx="470" cy="44" r="6" fill="#3fb950" filter="url(#glow)"><animate attributeName="opacity" values="1;0.35;1" dur="1.8s" repeatCount="indefinite"/></circle>')
    o.append('<circle cx="470" cy="44" r="6" fill="none" stroke="#3fb950" stroke-width="1.5"><animate attributeName="r" values="6;15" dur="1.8s" repeatCount="indefinite"/><animate attributeName="opacity" values="0.7;0" dur="1.8s" repeatCount="indefinite"/></circle>')
    o.append(text(484, 49, "LIVE", 13, "#3fb950", 700, family=MONO, extra='letter-spacing="1.5"'))
    o.append('<rect x="0" y="110" width="%d" height="2" fill="url(#accent)"/>' % W)
    # header shimmer
    o.append('<rect x="-200" y="110" width="200" height="2" fill="#ffffff" opacity="0.55"><animate attributeName="x" from="-200" to="%d" dur="6s" repeatCount="indefinite"/></rect>' % W)

    # ---------------- KEV panel
    px, py, pw, ph = 24, 130, 640, 372
    o.append('<rect x="%d" y="%d" width="%d" height="%d" rx="14" fill="url(#card)" stroke="#30363d"/>' % (px, py, pw, ph))
    o.append('<rect x="%d" y="%d" width="4" height="26" rx="2" fill="#f85149"/>' % (px + 18, py + 16))
    o.append(text(px + 32, py + 36, "Latest CISA KEV", 18, "#f0f6fc", 650))
    if kev:
        sub = "Catalog %s  \u00b7  %s entries" % (kev.get("version", ""), "{:,}".format(kev["count"]))
        if kev.get("cached"):
            sub += "  \u00b7  cached"
        o.append(text(px + pw - 18, py + 35, sub, 12, "#8b949e", 500, anchor="end", family=MONO))
    # column headers
    hy = py + 66
    o.append(text(px + 20, hy, "ADDED", 11, "#6e7681", 600, family=MONO, extra='letter-spacing="1"'))
    o.append(text(px + 92, hy, "CVE", 11, "#6e7681", 600, family=MONO, extra='letter-spacing="1"'))
    o.append(text(px + 236, hy, "VENDOR / PRODUCT", 11, "#6e7681", 600, family=MONO, extra='letter-spacing="1"'))
    o.append(text(px + 406, hy, "VULNERABILITY", 11, "#6e7681", 600, family=MONO, extra='letter-spacing="1"'))
    o.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#21262d"/>' % (px + 16, hy + 10, px + pw - 16, hy + 10))

    if kev and kev.get("rows"):
        rows = kev["rows"][:KEV_ROWS]
        rh = 58
        top = hy + 14
        n = len(rows)
        cyc = 3.0 * n  # each row highlighted for 3s
        o.append('<g clip-path="url(#kevclip)">')
        for i, r in enumerate(rows):
            ry = top + i * rh
            # staggered fade-in on load
            o.append('<g><animate attributeName="opacity" from="0" to="1" dur="0.7s" begin="%.2fs" fill="freeze"/>' % (0.25 + i * 0.18))
            # highlight sweep that cycles through rows
            begin = i * 3.0
            kt = []
            vals_op = []
            seq = [(0.0, 0.0)]
            o.append('<rect x="%d" y="%d" width="%d" height="%d" rx="8" fill="#1f6feb" opacity="0">'
                     '<animate attributeName="opacity" values="0;0.16;0.16;0;0" keyTimes="0;0.04;0.17;0.21;1" dur="%ss" begin="%ss" repeatCount="indefinite"/>'
                     '</rect>' % (px + 10, ry + 2, pw - 20, rh - 6, cyc, begin))
            o.append('<rect x="%d" y="%d" width="3" height="%d" rx="1.5" fill="#58a6ff" opacity="0">'
                     '<animate attributeName="opacity" values="0;1;1;0;0" keyTimes="0;0.04;0.17;0.21;1" dur="%ss" begin="%ss" repeatCount="indefinite"/>'
                     '</rect>' % (px + 10, ry + 8, rh - 18, cyc, begin))
            base = ry + 25
            o.append(text(px + 20, base + 4, fmt_date(r["added"]), 13, "#8b949e", 500, family=MONO))
            o.append(text(px + 92, base + 4, r["cve"], 13.5, "#79c0ff", 600, family=MONO))
            vp = r["vendor"]
            o.append(text(px + 236, base - 3, fit_px(vp, VENDOR_PX, 13.5, 600), 13.5, "#e6edf3", 600))
            o.append(text(px + 236, base + 15, fit_px(r["product"], VENDOR_PX, 12, 400), 12, "#8b949e", 400))
            # wrap title into up to 2 lines that each fit the column width
            lines = wrap_px(r["title"], TITLE_PX, 12.5, 400, 2)
            if len(lines) == 1:
                o.append(text(px + 406, base + 4, lines[0], 12.5, "#c9d1d9", 400))
            else:
                o.append(text(px + 406, base - 3, lines[0], 12.5, "#c9d1d9", 400))
                o.append(text(px + 406, base + 15, lines[1], 12.5, "#c9d1d9", 400))
            o.append('</g>')
            if i < n - 1:
                o.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#21262d" stroke-opacity="0.7"/>' % (px + 16, ry + rh - 1, px + pw - 16, ry + rh - 1))
        o.append('</g>')
    else:
        o.append(text(px + pw / 2, py + ph / 2, "CISA KEV feed unavailable right now", 14, "#8b949e", 500, anchor="middle"))

    # ---------------- right column: crypto mood
    rx, rw = 680, 396
    cy0, ch = 130, 182
    o.append('<rect x="%d" y="%d" width="%d" height="%d" rx="14" fill="url(#card)" stroke="#30363d"/>' % (rx, cy0, rw, ch))
    o.append(text(rx + 18, cy0 + 28, "Crypto Mood", 16, "#f0f6fc", 650))
    o.append(text(rx + rw - 18, cy0 + 28, "Fear & Greed Index", 11.5, "#8b949e", 500, anchor="end"))
    if fng:
        v = int(fng["value"])
        col = fng_color(v)
        gcx, gcy, gr = rx + 104, cy0 + 132, 66
        segs = [(180, 136.8, "#f85149"), (136.8, 100.8, "#f0883e"), (100.8, 79.2, "#d29922"),
                (79.2, 45, "#7ee787"), (45, 0, "#3fb950")]
        o.append(gauge(gcx, gcy, gr, v / 100.0, col, "g1", segments=segs))
        o.append(text(gcx, gcy - 17, str(v), 34, col, 750, anchor="middle", extra='opacity="1"><animate attributeName="opacity" from="0" to="1" dur="0.8s" begin="0.9s" fill="freeze"/'))
        o.append(text(gcx, gcy + 4, fng.get("label", ""), 12.5, "#c9d1d9", 600, anchor="middle"))
        o.append(text(gcx - gr - 4, gcy + 18, "0", 10, "#6e7681", 500, anchor="middle", family=MONO))
        o.append(text(gcx + gr + 4, gcy + 18, "100", 10, "#6e7681", 500, anchor="middle", family=MONO))
        # history sparkline
        hist = [h["value"] for h in fng.get("history", [])]
        sx = rx + 214
        o.append(text(sx, cy0 + 62, "Last %d days" % len(hist), 11.5, "#8b949e", 500))
        o.append(sparkline(sx, cy0 + 72, 160, 46, hist, col))
        if len(hist) >= 2:
            delta = hist[-1] - hist[0]
            o.append(text(sx, cy0 + 138, "%+d vs %d days ago" % (delta, len(hist) - 1), 11.5, "#8b949e", 500, family=MONO))
        src = "Source: Alternative.me" + ("  \u00b7  " + fmt_date(fng.get("date", "")) if fng.get("date") else "")
        o.append(text(sx, cy0 + 158, src, 10, "#6e7681", 500))
    else:
        o.append(text(rx + rw / 2, cy0 + 100, "Crypto Fear & Greed unavailable", 13, "#8b949e", 500, anchor="middle"))

    # ---------------- right column: equity mood (VIX proxy)
    vy0 = 320
    o.append('<rect x="%d" y="%d" width="%d" height="%d" rx="14" fill="url(#card)" stroke="#30363d"/>' % (rx, vy0, rw, ch))
    o.append(text(rx + 18, vy0 + 28, "Equity Mood", 16, "#f0f6fc", 650))
    o.append(text(rx + rw - 18, vy0 + 28, "VIX proxy", 11.5, "#8b949e", 500, anchor="end"))
    if vix:
        val = float(vix["value"])
        band, col, idx = vix_band(val)
        gcx, gcy, gr = rx + 104, vy0 + 132, 66
        # scale 10..40 mapped onto the semicircle
        frac = (val - 10.0) / 30.0
        segs = [(180, 150, "#3fb950"), (150, 120, "#7ee787"), (120, 60, "#d29922"), (60, 0, "#f85149")]
        o.append(gauge(gcx, gcy, gr, frac, col, "g2", segments=segs))
        o.append(text(gcx, gcy - 17, "%.2f" % val, 32, col, 750, anchor="middle", extra='opacity="1"><animate attributeName="opacity" from="0" to="1" dur="0.8s" begin="1.1s" fill="freeze"/'))
        o.append(text(gcx, gcy + 4, "VIX close", 12, "#c9d1d9", 600, anchor="middle"))
        o.append(text(gcx - gr - 2, gcy + 18, "10", 10, "#6e7681", 500, anchor="middle", family=MONO))
        o.append(text(gcx + gr + 2, gcy + 18, "40+", 10, "#6e7681", 500, anchor="middle", family=MONO))
        sx = rx + 214
        o.append(text(sx, vy0 + 60, band, 14, col, 650))
        hist = [h[1] for h in vix.get("history", [])]
        o.append(sparkline(sx, vy0 + 70, 160, 44, hist, col))
        o.append(text(sx, vy0 + 130, "30 trading days", 11, "#6e7681", 500))
        prev = vix.get("prev")
        if prev is not None:
            o.append(text(sx + 160, vy0 + 130, "%+.2f d/d" % (val - float(prev)), 11, "#8b949e", 500, anchor="end", family=MONO))
        o.append(text(sx, vy0 + 150, "Cboe VIX via FRED  \u00b7  " + fmt_date(vix.get("date", "")), 11, "#6e7681", 500))
        o.append(text(sx, vy0 + 166, "Higher VIX = higher volatility", 10.5, "#6e7681", 400))
    else:
        o.append(text(rx + rw / 2, vy0 + 100, "VIX data unavailable", 13, "#8b949e", 500, anchor="middle"))

    # ---------------- platforms strip
    # Four equal columns (3 platforms + totals) inside the card, separated by
    # divider lines centered in >= 16px gutters. Each column stacks three lines:
    # name / domain / tool count, so nothing runs into the next column.
    sy, sh = 516, 90
    o.append('<rect x="24" y="%d" width="%d" height="%d" rx="14" fill="url(#card)" stroke="#30363d"/>' % (sy, W - 48, sh))
    plats = [("Finance Simplified", "getfinancesimplified.com", 23, "#58a6ff"),
             ("Cyber Simplified", "getcybersimplified.com", 18, "#2dd4bf"),
             ("Crypto Simplified", "getcryptosimplified.com", 18, "#a78bfa")]
    gutter = 24
    col_w = ((W - 48) - 2 * 18 - 3 * gutter) / 4.0  # 18px inner padding each side
    col_x = [42 + i * (col_w + gutter) for i in range(4)]
    l1, l2, l3 = sy + 30, sy + 52, sy + 72
    for i, (nm, dom, tools, col) in enumerate(plats):
        x = col_x[i]
        o.append('<circle cx="%.1f" cy="%d" r="4.5" fill="%s"><animate attributeName="opacity" values="1;0.45;1" dur="2.4s" begin="%ss" repeatCount="indefinite"/></circle>' % (x + 5, l1 - 5, col, i * 0.6))
        o.append(text("%.1f" % (x + 18), l1, nm, 14.5, "#f0f6fc", 650))
        o.append(text("%.1f" % (x + 18), l2, dom, 11.5, "#8b949e", 500, family=MONO))
        o.append(text("%.1f" % (x + 18), l3, "%d live MCP tools" % tools, 11.5, "#8b949e", 500, family=MONO))
    for i in range(3):
        dx = col_x[i] + col_w + gutter / 2.0
        o.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="#21262d"/>' % (dx, sy + 16, dx, sy + sh - 16))
    bx = col_x[3]
    total = sum(p[2] for p in plats)
    o.append(text("%.1f" % bx, l1 + 1, str(total), 24, "#f0f6fc", 750))
    o.append(text("%.1f" % (bx + 36), l1, "live MCP tools", 12.5, "#c9d1d9", 600))
    o.append(text("%.1f" % bx, l2, "A2A 0.3.0  \u00b7  MCP Registry", 11.5, "#8b949e", 500, family=MONO))
    o.append(text("%.1f" % bx, l3, "Base x402", 11.5, "#8b949e", 500, family=MONO))

    # ---------------- footer (two lines so source credits never collide with the timestamp)
    o.append(text(28, 617, "Sources: CISA KEV catalog  \u00b7  Crypto Fear & Greed Index: Alternative.me  \u00b7  Cboe Volatility Index: VIX [VIXCLS] via FRED, Federal Reserve Bank of St. Louis", 10.5, "#6e7681", 400))
    o.append(text(28, 632, "Updated %s  \u00b7  Refreshed every 6 hours by GitHub Actions" % gen_label, 10.5, "#6e7681", 400))
    o.append(text(W - 28, 632, "IT & OT Security Consulting: getcybersimplified.com/consulting  \u00b7  X: @nullnoob", 10.5, "#8b949e", 500, anchor="end"))

    o.append('</g>')
    o.append('<rect x="1" y="1" width="%d" height="%d" rx="18" fill="none" stroke="#30363d" stroke-width="2"/>' % (W - 2, H - 2))
    o.append('</svg>')
    return "\n".join(o) + "\n"

# ---------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(here), "dashboard.svg"))
    args = ap.parse_args()

    prev = load_previous(args.out)
    status: list = []
    state = {
        "kev": resolve("kev", get_kev, prev, status),
        "fng": resolve("fng", get_fng, prev, status),
        "vix": resolve("vix", get_vix, prev, status),
        "generated": utc_now().isoformat(),
    }
    for s in status:
        print(s)

    if all(state[k] is None for k in ("kev", "fng", "vix")) and os.path.exists(args.out):
        print("All feeds failed and no cached data; leaving existing dashboard.svg unchanged.")
        return 1

    svg = build_svg(state)
    ET.fromstring(svg.encode("utf-8"))  # validate well-formed XML before writing

    # Keep the previous "generated" timestamp if nothing else changed, to avoid empty commits.
    def comparable(st):
        out = {}
        for k in ("kev", "fng", "vix"):
            v = st.get(k)
            # Ignore fetch time so unchanged data never produces an empty commit.
            out[k] = {kk: vv for kk, vv in v.items() if kk != "fetched"} if isinstance(v, dict) else v
        return json.dumps(out, sort_keys=True)
    if prev and comparable(prev) == comparable(state) and os.path.exists(args.out):
        print("No data changes; dashboard.svg left unchanged.")
    else:
        tmp = args.out + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(svg)
        os.replace(tmp, args.out)
        print("Wrote", args.out)

    k, f, v = state["kev"], state["fng"], state["vix"]
    if k:
        print("CISA KEV catalog %s, %s entries, released %s" % (k.get("version"), k.get("count"), k.get("released")))
        for r in k["rows"]:
            print("  %s  %s  %s / %s  %s" % (r["added"], r["cve"], r["vendor"], r["product"], r["title"]))
    if f:
        print("Crypto Fear & Greed (Alternative.me): %s %s (%s)" % (f["value"], f["label"], f["date"]))
    if v:
        print("VIX close (Cboe via FRED): %.2f on %s" % (v["value"], v["date"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
