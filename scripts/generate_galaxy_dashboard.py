#!/usr/bin/env python3
"""Generate the NullNoob galaxy-to-city profile dashboard (5 seamless SVG panels).

Pure Python standard library. Designed to be re-run every 6 hours by GitHub Actions.

Panels (global canvas 1200 x 820; each panel is its own SVG so the README can wrap
each one in its own <a href> link, because GitHub strips links inside <img> SVGs):
  assets/profile-hero.svg   1200x320  galaxy sky + skyline tops     -> github.com/cybersimplified
  assets/panel-cyber.svg     400x380  CISA KEV + Cyber MCP tools    -> getcybersimplified.com
  assets/panel-finance.svg   400x380  SEC Form 4 + VIX via FRED     -> getfinancesimplified.com
  assets/panel-crypto.svg    400x380  Crypto Fear & Greed + BTC/ETH -> getcryptosimplified.com
  assets/panel-footer.svg   1200x120  street, reflections, trilogy  -> getcybersimplified.com/consulting/

Public feeds (one polite request each per run, descriptive User-Agent, short timeout):
  * CISA Known Exploited Vulnerabilities catalog (JSON)
  * Finance Simplified public RSS of SEC Form 4 insider open-market buys
  * FRED VIXCLS, Cboe Volatility Index via FRED (Copyrighted: Citation Required)
  * Alternative.me Crypto Fear & Greed Index (attribution required)
  * Coinbase public spot prices for BTC-USD and ETH-USD (no key)
  * Live MCP tools/list counts for the Finance, Cyber and Crypto Simplified servers

Each panel stores the last good data as base64 JSON in <metadata id="dashboard-state">.
If a feed fails, the cached values are reused and the panel is marked "cached".
If nothing changed, no file is rewritten (no empty commits).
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
import sys
import urllib.request
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from xml.sax.saxutils import escape

VERSION = "2.0"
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

GW, GH = 1200, 820
HERO_H = 320
PANEL_H = 380
FOOT_Y = 700
PANELS = {
    "hero": ("assets/profile-hero.svg", 0, 0, 1200, 320),
    "cyber": ("assets/panel-cyber.svg", 0, 320, 400, 380),
    "finance": ("assets/panel-finance.svg", 400, 320, 400, 380),
    "crypto": ("assets/panel-crypto.svg", 800, 320, 400, 380),
    "footer": ("assets/panel-footer.svg", 0, 700, 1200, 120),
}
SEED = 20261223
SANS = "system-ui, -apple-system, 'Segoe UI', 'Liberation Sans', 'DejaVu Sans', sans-serif"
MONO = "ui-monospace, 'SFMono-Regular', Consolas, 'Liberation Mono', 'DejaVu Sans Mono', monospace"

# Skyline palette shared by every panel (defined identically in each file).
SKY_TOP = "#02030c"


# ------------------------------------------------------------------ utilities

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
    s = ("%.2f" % v).rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def fetch(url: str, data: bytes | None = None, headers: dict | None = None, timeout: int = TIMEOUT, attempts: int = 2) -> bytes:
    last = None
    for i in range(attempts):
        try:
            return _fetch_once(url, data, headers, timeout)
        except Exception as e:  # retry once on transient timeouts / 5xx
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
    """Conservative width estimate (above DejaVu Sans advances), times 1.10 safety margin."""
    if mono:
        return len(s) * size * 0.64 * 1.10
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
    return em * size * (1.06 if weight >= 600 else 1.0) * 1.10


def fit_px(value, max_px: float, size: float, weight: int = 400, mono: bool = False) -> str:
    s = clean(value, 240)
    if est_width(s, size, weight, mono) <= max_px:
        return s
    base = s.rstrip("\u2026").rstrip()
    while base and est_width(base + "\u2026", size, weight, mono) > max_px:
        base = base[:-1].rstrip()
    return base + "\u2026"


def compact_shares(value) -> str:
    """Format a share count compactly: 300 -> '300', 1,000 -> '1,000', 450,000 -> '450K', 1,961,061 -> '1.96M'."""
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
    """Fit 'prefix + suffix' into max_px, shortening only the prefix so the suffix (e.g. share count) stays intact."""
    full = prefix + suffix
    if est_width(full, size, weight) <= max_px:
        return full
    room = max_px - est_width(suffix, size, weight)
    if room <= 0 or not prefix:
        return fit_px(full, max_px, size, weight)
    return fit_px(prefix, room, size, weight).rstrip() + suffix


def text(x, y, s, size=14, fill="#e6edf3", weight=400, anchor="start", family=None, extra="") -> str:
    return ('<text x="%s" y="%s" font-family="%s" font-size="%s" font-weight="%s" fill="%s" text-anchor="%s"%s>%s</text>'
            % (f(x), f(y), family or SANS, f(size), weight, fill, anchor, (" " + extra) if extra else "", esc(s)))


def polar(cx, cy, r, deg):
    a = math.radians(deg)
    return cx + r * math.cos(a), cy + r * math.sin(a)


def arc(cx, cy, r, a0, a1) -> str:
    x0, y0 = polar(cx, cy, r, a0)
    x1, y1 = polar(cx, cy, r, a1)
    large = 1 if abs(a1 - a0) > 180 else 0
    sweep = 1 if a1 > a0 else 0
    return "M %s %s A %s %s 0 %d %d %s %s" % (f(x0), f(y0), f(r), f(r), large, sweep, f(x1), f(y1))


# ------------------------------------------------------------------ feeds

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
            short = short[len(vendor) + 1:]
        if short.lower().endswith(" vulnerability"):
            short = short[: -len(" vulnerability")]
        out.append({"cve": cve, "vendor": vendor, "product": product, "title": clean(short or name, 80),
                    "added": clean(v.get("dateAdded", ""), 10)})
    return {"rows": out, "count": int(d.get("count") or len(vulns)),
            "version": clean(d.get("catalogVersion", ""), 20), "fetched": utc_now().isoformat(), "cached": False}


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
        items.append({"who": clean(who, 60), "shares": m.group(1) if m else "", "ticker": m.group(2) if m else "",
                      "date": date, "desc": desc})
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
    return {"history": obs, "value": obs[-1][1], "date": obs[-1][0],
            "prev": obs[-2][1] if len(obs) > 1 else None, "fetched": utc_now().isoformat(), "cached": False}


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
    hist.reverse()
    return {"history": hist, "value": hist[-1]["value"], "label": hist[-1]["label"],
            "date": hist[-1]["date"], "fetched": utc_now().isoformat(), "cached": False}


def _coinbase(url: str) -> float:
    d = json.loads(fetch(url).decode("utf-8"))
    v = float(d["data"]["amount"])
    if not v > 0:
        raise ValueError("bad price")
    return v


def get_prices() -> dict:
    return {"btc": _coinbase(BTC_URL), "eth": _coinbase(ETH_URL), "source": "Coinbase",
            "fetched": utc_now().isoformat(), "cached": False}


def get_mcp() -> dict:
    out = {}
    for k, url in MCP_URLS.items():
        try:
            body = fetch(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(),
                         headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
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


# ------------------------------------------------------------------ state cache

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
            status.append("%s: FAILED (%s); reused cached values from %s" % (name, e, old.get("fetched", "?")))
            return old
        status.append("%s: FAILED (%s); no cached values" % (name, e))
        return None


def mcp_counts(mcp: dict | None, prev: dict) -> dict:
    out = {}
    old = (prev.get("mcp") or {})
    for k in ("finance", "cyber", "crypto"):
        v = (mcp or {}).get(k)
        if v is None:
            v = old.get(k) or MCP_FALLBACK[k]
        out[k] = int(v)
    return out


# ------------------------------------------------------------------ scene: sky and city

def sky_defs() -> str:
    return """
<linearGradient id="sky" x1="0" y1="0" x2="0" y2="820" gradientUnits="userSpaceOnUse">
  <stop offset="0" stop-color="#01020a"/>
  <stop offset="0.18" stop-color="#070a24"/>
  <stop offset="0.33" stop-color="#141040"/>
  <stop offset="0.42" stop-color="#2a1650"/>
  <stop offset="0.50" stop-color="#1b1440"/>
  <stop offset="0.72" stop-color="#0b0f2a"/>
  <stop offset="1" stop-color="#05060f"/>
</linearGradient>
<radialGradient id="neb1" cx="0.5" cy="0.5" r="0.5">
  <stop offset="0" stop-color="#7c3aed" stop-opacity="0.55"/>
  <stop offset="0.5" stop-color="#4c1d95" stop-opacity="0.22"/>
  <stop offset="1" stop-color="#4c1d95" stop-opacity="0"/>
</radialGradient>
<radialGradient id="neb2" cx="0.5" cy="0.5" r="0.5">
  <stop offset="0" stop-color="#06b6d4" stop-opacity="0.38"/>
  <stop offset="0.55" stop-color="#0e7490" stop-opacity="0.14"/>
  <stop offset="1" stop-color="#0e7490" stop-opacity="0"/>
</radialGradient>
<radialGradient id="neb3" cx="0.5" cy="0.5" r="0.5">
  <stop offset="0" stop-color="#ec4899" stop-opacity="0.34"/>
  <stop offset="0.6" stop-color="#9d174d" stop-opacity="0.12"/>
  <stop offset="1" stop-color="#9d174d" stop-opacity="0"/>
</radialGradient>
<radialGradient id="core" cx="0.5" cy="0.5" r="0.5">
  <stop offset="0" stop-color="#fff7e0" stop-opacity="0.95"/>
  <stop offset="0.25" stop-color="#fcd9ff" stop-opacity="0.55"/>
  <stop offset="0.6" stop-color="#a78bfa" stop-opacity="0.18"/>
  <stop offset="1" stop-color="#6d28d9" stop-opacity="0"/>
</radialGradient>
<radialGradient id="horizon" cx="0.5" cy="0.5" r="0.5">
  <stop offset="0" stop-color="#fb923c" stop-opacity="0.42"/>
  <stop offset="0.45" stop-color="#c2410c" stop-opacity="0.16"/>
  <stop offset="1" stop-color="#7c2d12" stop-opacity="0"/>
</radialGradient>
<radialGradient id="horizon2" cx="0.5" cy="0.5" r="0.5">
  <stop offset="0" stop-color="#f472b6" stop-opacity="0.22"/>
  <stop offset="1" stop-color="#f472b6" stop-opacity="0"/>
</radialGradient>
<linearGradient id="bldFar" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0" stop-color="#1d1b45"/>
  <stop offset="1" stop-color="#0d0e26"/>
</linearGradient>
<linearGradient id="bldMid" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0" stop-color="#13132f"/>
  <stop offset="1" stop-color="#07081a"/>
</linearGradient>
<linearGradient id="bldNear" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0" stop-color="#0b0c1f"/>
  <stop offset="1" stop-color="#04050d"/>
</linearGradient>
<linearGradient id="street" x1="0" y1="700" x2="0" y2="820" gradientUnits="userSpaceOnUse">
  <stop offset="0" stop-color="#06071300"/>
  <stop offset="0.25" stop-color="#05060f"/>
  <stop offset="1" stop-color="#02030a"/>
</linearGradient>
<linearGradient id="glass" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0" stop-color="#0b1026" stop-opacity="0.80"/>
  <stop offset="1" stop-color="#050714" stop-opacity="0.90"/>
</linearGradient>
<linearGradient id="shoot" x1="0" y1="0" x2="1" y2="0">
  <stop offset="0" stop-color="#ffffff" stop-opacity="0"/>
  <stop offset="1" stop-color="#ffffff" stop-opacity="1"/>
</linearGradient>
<filter id="soft" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="6"/></filter>
<filter id="soft2" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="2.2"/></filter>
<filter id="glow" x="-60%" y="-60%" width="220%" height="220%"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
"""


REDUCED = ("<style>@media (prefers-reduced-motion: reduce){animate,animateTransform,animateMotion{display:none}}</style>")


STAR_COLORS = ["#ffffff", "#ffffff", "#ffffff", "#dbeafe", "#fef3c7", "#fce7f3", "#cffafe", "#e9d5ff"]


def stars(rng: random.Random) -> str:
    o = []
    # deep field across hero and the upper part of the panels (sky shows above rooftops)
    n = 0
    while n < 170:
        x = rng.uniform(-5, 1205)
        y = rng.uniform(2, 380)
        # fewer stars near the horizon glow
        if y > 300 and rng.random() < 0.6:
            continue
        r = rng.choice([0.5, 0.6, 0.7, 0.8, 0.9, 1.1, 1.3, 1.6])
        keep = in_panel_y(y - 8, y + 8) and in_panel_x(x - 8, x + 8)
        col = rng.choice(STAR_COLORS)
        base = rng.uniform(0.35, 0.9)
        if keep:
            o.append('<circle cx="%s" cy="%s" r="%s" fill="%s" opacity="%s">' % (f(x), f(y), f(r), col, f(base)))
        twinkle = rng.random() < 0.72
        if twinkle:
            dur = rng.uniform(1.6, 9.5)
            begin = -rng.uniform(0, dur)
            lo = rng.uniform(0.08, 0.35)
            hi = min(1.0, base + rng.uniform(0.15, 0.5))
            if keep:
                o.append('<animate attributeName="opacity" values="%s;%s;%s" dur="%ss" begin="%ss" repeatCount="indefinite"/>'
                         % (f(base), f(hi if rng.random() < 0.5 else lo), f(lo if rng.random() < 0.5 else base), f(dur), f(begin)))
        if keep:
            o.append('</circle>')
        n += 1
    # a few bright stars with cross sparkle
    for _ in range(7):
        x = rng.uniform(30, 1170)
        y = rng.uniform(12, 200)
        s = rng.uniform(4, 7)
        dur = rng.uniform(3, 7)
        if not (in_panel_y(y - 8, y + 8) and in_panel_x(x - 8, x + 8)):
            continue
        o.append('<g stroke="#ffffff" stroke-width="0.8" opacity="0.85" filter="url(#soft2)">'
                 '<line x1="%s" y1="%s" x2="%s" y2="%s"/><line x1="%s" y1="%s" x2="%s" y2="%s"/>'
                 '<animate attributeName="opacity" values="0.25;1;0.25" dur="%ss" begin="%ss" repeatCount="indefinite"/>'
                 '</g><circle cx="%s" cy="%s" r="1.3" fill="#ffffff"/>'
                 % (f(x - s), f(y), f(x + s), f(y), f(x), f(y - s), f(x), f(y + s), f(dur), f(-rng.uniform(0, dur)), f(x), f(y)))
    return "".join(o)


def galaxy(rng: random.Random) -> str:
    """Spiral galaxy in the upper right, slowly rotating."""
    cx, cy = 985, 92
    o = ['<g transform="translate(%d %d)">' % (cx, cy)]
    o.append('<ellipse rx="190" ry="70" fill="url(#neb1)" opacity="0.9"/>')
    o.append('<g transform="rotate(-18)"><g>')
    o.append('<animateTransform attributeName="transform" type="rotate" from="0" to="360" dur="240s" repeatCount="indefinite"/>')
    # spiral arms of small stars
    for arm in range(2):
        for i in range(70):
            t = i / 70.0
            ang = arm * math.pi + t * 3.6 * math.pi / 1.6
            rad = 10 + t * 120
            px = math.cos(ang) * rad + rng.uniform(-7, 7) * (0.4 + t)
            py = (math.sin(ang) * rad + rng.uniform(-5, 5) * (0.4 + t)) * 0.36
            rr = rng.uniform(0.4, 1.3) * (1.2 - t * 0.5)
            col = rng.choice(["#ffffff", "#e0e7ff", "#fbcfe8", "#bae6fd", "#fde68a"])
            op = rng.uniform(0.35, 0.95) * (1 - t * 0.4)
            o.append('<circle cx="%s" cy="%s" r="%s" fill="%s" opacity="%s"/>' % (f(px), f(py), f(rr), col, f(op)))
    o.append('</g></g>')
    o.append('<ellipse rx="46" ry="17" fill="url(#core)" transform="rotate(-18)"/>')
    o.append('<circle r="4" fill="#fffaf0" opacity="0.95" filter="url(#soft2)"><animate attributeName="opacity" values="0.7;1;0.7" dur="5s" repeatCount="indefinite"/></circle>')
    o.append('</g>')
    # second faint galaxy, upper left
    o.append('<g transform="translate(150 70) rotate(24)" opacity="0.8"><ellipse rx="70" ry="22" fill="url(#neb2)"/>'
             '<ellipse rx="20" ry="7" fill="url(#core)" opacity="0.7"/></g>')
    return "".join(o)


def nebulae() -> str:
    return ('<ellipse cx="420" cy="120" rx="420" ry="150" fill="url(#neb1)" opacity="0.55">'
            '<animate attributeName="opacity" values="0.4;0.65;0.4" dur="18s" repeatCount="indefinite"/></ellipse>'
            '<ellipse cx="760" cy="60" rx="380" ry="120" fill="url(#neb2)" opacity="0.6">'
            '<animate attributeName="opacity" values="0.45;0.7;0.45" dur="23s" begin="-7s" repeatCount="indefinite"/></ellipse>'
            '<ellipse cx="250" cy="230" rx="360" ry="110" fill="url(#neb3)" opacity="0.5">'
            '<animate attributeName="opacity" values="0.35;0.6;0.35" dur="27s" begin="-12s" repeatCount="indefinite"/></ellipse>'
            '<ellipse cx="1060" cy="250" rx="300" ry="90" fill="url(#neb2)" opacity="0.45"/>')


def shooting_stars() -> str:
    o = []
    specs = [  # start, end, dur, begin, length, color
        ((180, 20), (560, 150), 9.0, 0.5, 90, "#ffffff"),
        ((700, -10), (1080, 120), 12.0, 4.0, 110, "#bae6fd"),
        ((420, 10), (760, 170), 14.0, 8.5, 80, "#fbcfe8"),
    ]
    for (x0, y0), (x1, y1), dur, begin, ln, col in specs:
        ang = math.degrees(math.atan2(y1 - y0, x1 - x0))
        path = "M %s %s L %s %s" % (f(x0), f(y0), f(x1), f(y1))
        o.append('<g opacity="0" transform="rotate(%s)">' % f(ang))
        o.append('<line x1="%s" y1="0" x2="0" y2="0" stroke="url(#shoot)" stroke-width="1.6" stroke-linecap="round"/>' % f(-ln))
        o.append('<circle r="1.8" fill="%s" filter="url(#soft2)"/>' % col)
        o.append('<animateMotion path="%s" dur="%ss" begin="%ss" repeatCount="indefinite" calcMode="linear"/>' % (path, f(dur), f(begin)))
        # visible only during the first ~14% of the cycle
        o.append('<animate attributeName="opacity" values="0;1;1;0;0" keyTimes="0;0.015;0.09;0.14;1" dur="%ss" begin="%ss" repeatCount="indefinite"/>' % (f(dur), f(begin)))
        o.append('</g>')
    return "".join(o)


def orbit() -> str:
    """Glowing orbital ring with a telemetry satellite drifting across the upper sky."""
    o = ['<g fill="none" stroke="#7dd3fc" stroke-opacity="0.28" stroke-width="0.8">']
    o.append('<ellipse cx="600" cy="150" rx="520" ry="92" transform="rotate(-7 600 150)" stroke-dasharray="2 7"/>')
    o.append('<ellipse cx="600" cy="150" rx="420" ry="64" transform="rotate(-7 600 150)" stroke-opacity="0.16"/>')
    o.append('</g>')
    path = "M 80 214 A 520 92 -7 1 1 1120 86"
    o.append('<g><circle r="3" fill="#67e8f9" filter="url(#glow)"/><circle r="9" fill="#22d3ee" opacity="0.18"/>'
             '<animateMotion path="M 1120 86 A 520 92 -7 1 0 80 214" dur="38s" repeatCount="indefinite"/></g>')
    o.append('<g><circle r="2.2" fill="#f0abfc" filter="url(#glow)"/>'
             '<animateMotion path="M 180 118 A 420 64 -7 1 1 1020 182" dur="52s" repeatCount="indefinite"/></g>')
    # constellation lines, left side
    pts = [(300, 52), (338, 84), (372, 60), (410, 104), (446, 78)]
    o.append('<g stroke="#c4b5fd" stroke-opacity="0.35" stroke-width="0.7">')
    for (a, b) in zip(pts, pts[1:]):
        o.append('<line x1="%d" y1="%d" x2="%d" y2="%d"/>' % (a + b))
    o.append('</g><g fill="#ede9fe">')
    for (x, y) in pts:
        o.append('<circle cx="%d" cy="%d" r="1.6"/>' % (x, y))
    o.append('</g>')
    return "".join(o)


DISTRICTS = {
    "cyber": ["#22d3ee", "#bae6fd", "#fcd34d", "#6ee7b7", "#a78bfa", "#a5f3fc"],
    "finance": ["#fbbf24", "#34d399", "#93c5fd", "#f59e0b", "#c4b5fd", "#fde68a"],
    "crypto": ["#f59e0b", "#2dd4bf", "#e879f9", "#bae6fd", "#f8fafc", "#fcd34d"],
}


def in_panel_x(x0: float, x1: float) -> bool:
    vx, vy, vw, vh = PANEL_BOX
    return x1 >= vx - 2 and x0 <= vx + vw + 2


def in_panel_y(y0: float, y1: float) -> bool:
    vx, vy, vw, vh = PANEL_BOX
    return y1 >= vy - 12 and y0 <= vy + vh + 12


def district_for(x: float) -> str:
    return "cyber" if x < 400 else ("finance" if x < 800 else "crypto")


def build_city(rng: random.Random) -> dict:
    """Deterministic skyline in global coordinates, shared by all panels."""
    layers = {}
    # far skyline: hazy, small windows
    far = []
    x = -10.0
    while x < 1210:
        w = rng.uniform(22, 52)
        top = rng.uniform(262, 318)
        far.append({"x": x, "w": w, "top": top, "kind": "flat"})
        x += w + rng.uniform(1, 5)
    layers["far"] = far
    mid = []
    x = -14.0
    while x < 1210:
        w = rng.uniform(34, 76)
        top = rng.uniform(215, 300)
        kind = rng.choice(["flat", "flat", "step", "antenna", "slope"])
        mid.append({"x": x, "w": w, "top": top, "kind": kind})
        x += w + rng.uniform(2, 8)
    layers["mid"] = mid
    near = []
    x = -20.0
    while x < 1210:
        w = rng.uniform(56, 112)
        top = rng.uniform(318, 392)
        kind = rng.choice(["flat", "step", "antenna", "flat"])
        near.append({"x": x, "w": w, "top": top, "kind": kind})
        x += w + rng.uniform(3, 10)
    layers["near"] = near
    # landmark spires
    layers["spires"] = [
        {"x": 176, "w": 54, "top": 196, "kind": "spire"},
        {"x": 588, "w": 62, "top": 182, "kind": "spire"},
        {"x": 1004, "w": 50, "top": 204, "kind": "spire"},
    ]
    return layers


def building_path(b: dict, bottom: float) -> str:
    x, w, top, kind = b["x"], b["w"], b["top"], b["kind"]
    if kind == "step":
        s = w * 0.22
        pts = [(x, bottom), (x, top + 18), (x + s, top + 18), (x + s, top), (x + w - s, top),
               (x + w - s, top + 18), (x + w, top + 18), (x + w, bottom)]
    elif kind == "slope":
        pts = [(x, bottom), (x, top + 14), (x + w, top), (x + w, bottom)]
    elif kind == "spire":
        s = w * 0.18
        pts = [(x, bottom), (x, top + 40), (x + s, top + 40), (x + s, top + 16), (x + w / 2, top),
               (x + w - s, top + 16), (x + w - s, top + 40), (x + w, top + 40), (x + w, bottom)]
    else:
        pts = [(x, bottom), (x, top), (x + w, top), (x + w, bottom)]
    return "M " + " L ".join("%s %s" % (f(a), f(c)) for a, c in pts) + " Z"


def windows_for(b: dict, rng: random.Random, layer: str, bottom: float) -> str:
    x, w, top = b["x"], b["w"], b["top"]
    pad = 5 if layer != "far" else 4
    ww, wh = (4.0, 5.5) if layer != "far" else (2.6, 3.4)
    gx, gy = (9.0, 11.0) if layer != "far" else (6.0, 7.0)
    inset_top = 12 if b["kind"] in ("step", "slope") else 8
    if b["kind"] == "spire":
        inset_top = 44
    o = []
    yy = top + inset_top
    palette = DISTRICTS[district_for(x + w / 2)]
    while yy + wh < bottom:
        xx = x + pad
        while xx + ww < x + w - pad + 0.1:
            lit = rng.random() < (0.62 if layer != "far" else 0.5)
            if lit:
                col = rng.choice(palette)
                if rng.random() < 0.035:
                    col = "#fb7185"  # occasional crimson alert tint
                peak = rng.uniform(0.55, 1.0) if layer != "far" else rng.uniform(0.35, 0.7)
                rect = '<rect x="%s" y="%s" width="%s" height="%s" fill="%s"' % (f(xx), f(yy), f(ww), f(wh), col)
                r = rng.random()
                if r < 0.55:
                    dur = rng.uniform(1.7, 11.3)
                    begin = -rng.uniform(0, dur)
                    off = rng.uniform(0.04, 0.18)
                    mode = rng.random()
                    if mode < 0.5:  # gentle breathing
                        vals = "%s;%s;%s" % (f(off), f(peak), f(off))
                        kt = ""
                    elif mode < 0.8:  # stays on, then switches off
                        vals = "%s;%s;%s;%s;%s" % (f(peak), f(peak), f(off), f(off), f(peak))
                        kt = ' keyTimes="0;0.55;0.6;0.9;1"'
                    else:  # flicker on
                        vals = "%s;%s;%s;%s" % (f(off), f(peak), f(peak * 0.7), f(off))
                        kt = ' keyTimes="0;0.1;0.7;1"'
                    o.append(rect + ' opacity="%s"><animate attributeName="opacity" values="%s"%s dur="%ss" begin="%ss" repeatCount="indefinite"/></rect>'
                             % (f(peak), vals, kt, f(dur), f(begin)))
                else:
                    o.append(rect + ' opacity="%s"/>' % f(peak))
            elif layer == "near" and rng.random() < 0.5:
                o.append('<rect x="%s" y="%s" width="%s" height="%s" fill="#1e2347" opacity="0.55"/>' % (f(xx), f(yy), f(ww), f(wh)))
            xx += gx
        yy += gy
    return "".join(o)


def beacon(b: dict, rng: random.Random) -> str:
    if b["kind"] not in ("antenna", "spire"):
        return ""
    x = b["x"] + b["w"] / 2
    top = b["top"]
    mast_top = top - (26 if b["kind"] == "spire" else 18)
    dur = rng.uniform(1.4, 3.2)
    return ('<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#475569" stroke-width="1.2"/>'
            '<circle cx="%s" cy="%s" r="2" fill="#f87171" filter="url(#glow)"><animate attributeName="opacity" values="1;0.1;1" dur="%ss" begin="%ss" repeatCount="indefinite"/></circle>'
            % (f(x), f(top + 2), f(x), f(mast_top), f(x), f(mast_top), f(dur), f(-rng.uniform(0, dur))))


def city(layers: dict) -> str:
    rng = random.Random(SEED + 1)
    bottom = 712.0
    o = []
    # horizon glow behind the skyline
    o.append('<ellipse cx="600" cy="335" rx="640" ry="95" fill="url(#horizon)"/>')
    o.append('<ellipse cx="260" cy="330" rx="300" ry="70" fill="url(#horizon2)"/>')
    o.append('<ellipse cx="960" cy="330" rx="300" ry="70" fill="url(#horizon2)"/>')
    for name, fill, op in (("far", "url(#bldFar)", 0.92), ("mid", "url(#bldMid)", 1.0)):
        o.append('<g opacity="%s">' % f(op))
        for b in layers[name]:
            if not in_panel_x(b["x"] - 4, b["x"] + b["w"] + 4):
                continue
            o.append('<path d="%s" fill="%s"/>' % (building_path(b, bottom), fill))
            o.append(windows_for(b, rng, name, bottom))
            o.append(beacon(b, rng))
        o.append('</g>')
    for b in layers["spires"]:
        if not in_panel_x(b["x"] - 4, b["x"] + b["w"] + 4):
            continue
        o.append('<path d="%s" fill="url(#bldMid)" stroke="#312e81" stroke-opacity="0.5" stroke-width="0.8"/>' % building_path(b, bottom))
        o.append(windows_for(b, rng, "mid", bottom))
        o.append(beacon(b, rng))
    for b in layers["near"]:
        if not in_panel_x(b["x"] - 4, b["x"] + b["w"] + 4):
            continue
        o.append('<path d="%s" fill="url(#bldNear)" stroke="#1e1b4b" stroke-opacity="0.7" stroke-width="0.8"/>' % building_path(b, bottom))
        o.append(windows_for(b, rng, "near", bottom))
        o.append(beacon(b, rng))
    return "".join(o)


def street(rng: random.Random) -> str:
    o = ['<rect x="0" y="690" width="1200" height="130" fill="url(#street)"/>']
    # waterfront reflection: blurred mirrored glow band
    o.append('<g opacity="0.35" filter="url(#soft)">')
    for i in range(90):
        x = rng.uniform(0, 1200)
        y = rng.uniform(706, 760)
        col = rng.choice(DISTRICTS[district_for(x)])
        o.append('<rect x="%s" y="%s" width="%s" height="2.2" fill="%s" opacity="%s">' % (f(x), f(y), f(rng.uniform(3, 9)), col, f(rng.uniform(0.3, 0.9))))
        if rng.random() < 0.5:
            dur = rng.uniform(2.5, 9)
            o.append('<animate attributeName="opacity" values="0.2;0.9;0.2" dur="%ss" begin="%ss" repeatCount="indefinite"/>' % (f(dur), f(-rng.uniform(0, dur))))
        o.append('</rect>')
    o.append('</g>')
    # suspension bridge silhouette across the water
    o.append('<g stroke="#0b0d22" fill="none">')
    o.append('<rect x="0" y="694" width="1200" height="7" fill="#07081a" stroke="none"/>')
    for tx in (330, 870):
        o.append('<rect x="%d" y="660" width="10" height="42" fill="#07081a" stroke="none"/>' % tx)
        o.append('<rect x="%d" y="668" width="10" height="4" fill="#07081a" stroke="none"/>' % tx)
    o.append('<path d="M 0 690 Q 165 664 330 662 Q 600 712 870 662 Q 1035 664 1200 690" stroke="#11133a" stroke-width="1.6"/>')
    for x in range(20, 1200, 24):
        # cable drop from main cable to deck
        if x < 330:
            t = (330 - x) / 330.0
            cy = 662 + (690 - 662) * (t ** 1.6) - 0  # approx
        elif x < 870:
            t = (x - 600) / 270.0
            cy = 662 + 50 * (1 - t * t) * 0 + (712 - 50 * (1 - ((x - 600) / 270.0) ** 2)) - 50
        else:
            t = (x - 870) / 330.0
            cy = 662 + (690 - 662) * (t ** 1.6)
        o.append('<line x1="%d" y1="%s" x2="%d" y2="695" stroke="#11133a" stroke-width="0.6"/>' % (x, f(cy), x))
    o.append('</g>')
    # bridge lights
    for x in range(12, 1200, 30):
        col = "#fde68a" if (x // 30) % 3 else "#67e8f9"
        dur = rng.uniform(2, 6)
        o.append('<circle cx="%d" cy="693" r="1.3" fill="%s" opacity="0.9"><animate attributeName="opacity" values="0.3;1;0.3" dur="%ss" begin="%ss" repeatCount="indefinite"/></circle>'
                 % (x, col, f(dur), f(-rng.uniform(0, dur))))
    return "".join(o)


# ------------------------------------------------------------------ HUD cards

CARD_X, CARD_Y, CARD_W, CARD_H = 14, 334, 372, 352


def card_frame(accent: str, accent2: str) -> str:
    x, y, w, h = CARD_X, CARD_Y, CARD_W, CARD_H
    return ('<rect x="%d" y="%d" width="%d" height="%d" rx="16" fill="url(#glass)" stroke="%s" stroke-opacity="0.45" stroke-width="1.2"/>'
            '<rect x="%d" y="%d" width="%d" height="3" rx="1.5" fill="%s" opacity="0.9" filter="url(#soft2)"/>'
            % (x, y, w, h, accent, x + 18, y, w - 36, accent2))


def live_dot(x, y, color="#34d399") -> str:
    return ('<circle cx="%s" cy="%s" r="4" fill="%s" filter="url(#glow)"><animate attributeName="opacity" values="1;0.25;1" dur="2.2s" repeatCount="indefinite"/></circle>'
            '<circle cx="%s" cy="%s" r="8" fill="%s" opacity="0.18"><animate attributeName="r" values="5;11;5" dur="2.2s" repeatCount="indefinite"/><animate attributeName="opacity" values="0.3;0;0.3" dur="2.2s" repeatCount="indefinite"/></circle>'
            % (f(x), f(y), color, f(x), f(y), color))


def header(title: str, sub: str, accent: str, cached: bool) -> str:
    o = [live_dot(34, 360, accent)]
    o.append(text(46, 365, title, 17, "#f8fafc", 700, extra='letter-spacing="0.6"'))
    o.append(text(370, 364, ("CACHED" if cached else "LIVE"), 10, "#fbbf24" if cached else "#34d399", 700, anchor="end", extra='letter-spacing="1.2"'))
    o.append(text(30, 384, sub, 11, "#94a3b8", 500))
    o.append('<line x1="30" y1="393" x2="370" y2="393" stroke="%s" stroke-opacity="0.25"/>' % accent)
    return "".join(o)


def cta(label: str, accent: str) -> str:
    w = 250
    x = 200 - w / 2
    y = 650
    return ('<rect x="%s" y="%s" width="%s" height="26" rx="13" fill="%s" fill-opacity="0.14" stroke="%s" stroke-opacity="0.75"/>'
            '<rect x="%s" y="%s" width="%s" height="26" rx="13" fill="none" stroke="%s" stroke-opacity="0.35" filter="url(#soft2)">'
            '<animate attributeName="stroke-opacity" values="0.15;0.6;0.15" dur="3.4s" repeatCount="indefinite"/></rect>'
            % (f(x), f(y), f(w), accent, accent, f(x), f(y), f(w), accent)
            + text(200, y + 17.5, label, 12, "#f8fafc", 600, anchor="middle"))


def gauge(cx, cy, r, frac, color, gid, track="#1f2547") -> str:
    frac = max(0.0, min(1.0, frac))
    a0, a1 = 150, 390
    sweep = a0 + (a1 - a0) * frac
    o = ['<path d="%s" fill="none" stroke="%s" stroke-width="9" stroke-linecap="round"/>' % (arc(cx, cy, r, a0, a1), track)]
    if frac > 0.005:
        ln = math.radians(sweep - a0) * r
        o.append('<path d="%s" fill="none" stroke="%s" stroke-width="9" stroke-linecap="round" filter="url(#glow)" stroke-dasharray="%s %s">'
                 '<animate attributeName="stroke-dasharray" from="0 %s" to="%s %s" dur="1.8s" fill="freeze"/></path>'
                 % (arc(cx, cy, r, a0, sweep), color, f(ln), f(ln + 2000), f(ln + 2000), f(ln), f(ln + 2000)))
        nx, ny = polar(cx, cy, r, sweep)
        o.append('<circle cx="%s" cy="%s" r="4.5" fill="#ffffff" opacity="0.9"/>' % (f(nx), f(ny)))
    return "".join(o)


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
    d = "M " + " L ".join("%s %s" % (f(a), f(b)) for a, b in pts)
    lx, ly = pts[-1]
    return ('<path d="%s" fill="none" stroke="%s" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>'
            '<circle cx="%s" cy="%s" r="2.6" fill="%s"><animate attributeName="r" values="2;4;2" dur="2.4s" repeatCount="indefinite"/></circle>'
            % (d, color, f(lx), f(ly), color))


def fng_color(v: int) -> str:
    if v < 25:
        return "#f87171"
    if v < 45:
        return "#fb923c"
    if v < 55:
        return "#facc15"
    if v < 75:
        return "#a3e635"
    return "#34d399"


def vix_band(v: float):
    if v < 15:
        return "Low volatility", "#34d399"
    if v < 20:
        return "Normal volatility", "#a3e635"
    if v < 30:
        return "Elevated volatility", "#fbbf24"
    return "High volatility", "#f87171"


def cyber_card(st: dict, mcp: dict) -> str:
    acc, acc2 = "#22d3ee", "#67e8f9"
    kev = st.get("kev")
    o = [card_frame(acc, acc2)]
    o.append(header("CYBER SIMPLIFIED", "Threat intel  ·  CISA Known Exploited Vulnerabilities", acc, bool(kev and kev.get("cached"))))
    if kev:
        o.append(text(30, 420, "CATALOG " + str(kev.get("version", "")), 11, acc2, 700, extra='letter-spacing="0.8"'))
        o.append(text(370, 421, "{:,} entries".format(int(kev.get("count", 0))), 13, "#f8fafc", 700, anchor="end"))
        o.append(text(30, 442, "LATEST ADDITIONS", 9.5, "#64748b", 700, extra='letter-spacing="1.2"'))
        o.append(text(370, 442, "ADDED", 9.5, "#64748b", 700, anchor="end", extra='letter-spacing="1.2"'))
        y = 464
        for r in kev.get("rows", [])[:4]:
            o.append('<rect x="30" y="%s" width="3" height="30" rx="1.5" fill="#f87171" opacity="0.85"/>' % f(y - 13))
            o.append(text(40, y, r["cve"], 12.5, "#7dd3fc", 700, family=MONO))
            o.append(text(370, y, fmt_date(r.get("added", "")), 11, "#94a3b8", 500, anchor="end"))
            line = (r.get("vendor", "") + " " + r.get("product", "")).strip()
            sub = (line + "  ·  " + r.get("title", "")) if line else r.get("title", "")
            o.append(text(40, y + 15, fit_px(sub, 330, 10.5, 400), 10.5, "#cbd5e1", 400))
            y += 42
    else:
        o.append(text(200, 500, "CISA KEV feed unavailable", 13, "#94a3b8", 500, anchor="middle"))
    o.append('<line x1="30" y1="616" x2="370" y2="616" stroke="%s" stroke-opacity="0.2"/>' % acc)
    o.append(text(30, 636, "%d live MCP tools for AI agents" % mcp["cyber"], 12, "#e2e8f0", 600))
    o.append(text(370, 636, "KEV · ICS · CVE", 10.5, "#94a3b8", 500, anchor="end"))
    o.append(cta("Explore getcybersimplified.com  →", acc))
    return "".join(o)


def finance_card(st: dict, mcp: dict) -> str:
    acc, acc2 = "#60a5fa", "#93c5fd"
    sec, vix = st.get("sec"), st.get("vix")
    o = ['<g transform="translate(400 0)">', card_frame(acc, acc2)]
    o.append(header("FINANCE SIMPLIFIED", "SEC Form 4 insider buys  ·  Equity mood", acc, bool((sec and sec.get("cached")) or (vix and vix.get("cached")))))
    o.append(text(30, 416, "LATEST SEC FILINGS", 9.5, "#64748b", 700, extra='letter-spacing="1.2"'))
    o.append(text(370, 416, "FILED", 9.5, "#64748b", 700, anchor="end", extra='letter-spacing="1.2"'))
    if sec:
        y = 438
        for it in sec.get("items", [])[:3]:
            o.append('<rect x="30" y="%s" width="3" height="28" rx="1.5" fill="#34d399" opacity="0.85"/>' % f(y - 12))
            head = it.get("ticker") or "Form 4"
            o.append(text(40, y, head, 12.5, "#86efac", 700, family=MONO))
            tw = est_width(head, 12.5, 700, True) / 1.10 + 10
            who = it.get("who", "")
            shares = compact_shares(it.get("shares", "")) if it.get("shares", "") else ""
            suffix = (" bought %s shares" % shares) if shares else ""
            # Keep the share count intact; shorten only the insider name if the line is too wide.
            o.append(text(40 + tw, y, fit_line_keep_suffix(who, suffix, 330 - tw - 48, 11.5, 500), 11.5, "#e2e8f0", 500))
            o.append(text(370, y, fmt_date(it.get("date", "")), 11, "#94a3b8", 500, anchor="end"))
            o.append(text(40, y + 14, "SEC Form 4  ·  open-market purchase (code P)", 10, "#94a3b8", 400))
            y += 38
    else:
        o.append(text(200, 470, "SEC filings feed unavailable", 13, "#94a3b8", 500, anchor="middle"))
    o.append('<line x1="30" y1="530" x2="370" y2="530" stroke="%s" stroke-opacity="0.2"/>' % acc)
    # VIX gauge on the left, sparkline on the right
    o.append(text(30, 548, "EQUITY MOOD  ·  VIX PROXY", 9.5, "#64748b", 700, extra='letter-spacing="1.2"'))
    if vix:
        val = float(vix["value"])
        label, col = vix_band(val)
        o.append(gauge(84, 592, 34, val / 40.0, col, "vix"))
        o.append(text(84, 596, "%.2f" % val, 17, col, 700, anchor="middle"))
        o.append(text(84, 609, "VIX close", 8.5, "#94a3b8", 500, anchor="middle"))
        o.append(text(140, 566, label, 12.5, col, 700))
        hist = [float(v) for _, v in vix.get("history", [])][-30:]
        o.append(sparkline(140, 574, 150, 26, hist, col))
        prev = vix.get("prev")
        chg = ""
        if prev:
            d = val - float(prev)
            chg = "  ·  %s%.2f d/d" % ("+" if d >= 0 else "", d)
        o.append(text(140, 614, "30 trading days" + chg, 10, "#94a3b8", 500))
        o.append(text(370, 566, fmt_date(vix.get("date", "")), 10.5, "#94a3b8", 500, anchor="end"))
    else:
        o.append(text(200, 590, "VIX via FRED unavailable", 13, "#94a3b8", 500, anchor="middle"))
    o.append('<line x1="30" y1="622" x2="370" y2="622" stroke="%s" stroke-opacity="0.2"/>' % acc)
    o.append(text(30, 640, "%d live MCP tools for AI agents" % mcp["finance"], 12, "#e2e8f0", 600))
    o.append(text(370, 640, "Form 4 · 13F", 10.5, "#94a3b8", 500, anchor="end"))
    o.append(cta("Explore getfinancesimplified.com  →", acc))
    o.append('</g>')
    return "".join(o)


def crypto_card(st: dict, mcp: dict) -> str:
    acc, acc2 = "#c084fc", "#e9d5ff"
    fng, px = st.get("fng"), st.get("prices")
    o = ['<g transform="translate(800 0)">', card_frame(acc, acc2)]
    o.append(header("CRYPTO SIMPLIFIED", "Crypto mood  ·  BTC and ETH spot", acc, bool((fng and fng.get("cached")) or (px and px.get("cached")))))
    o.append(text(30, 416, "CRYPTO FEAR & GREED INDEX", 9.5, "#64748b", 700, extra='letter-spacing="1.2"'))
    if fng:
        val = int(fng["value"])
        col = fng_color(val)
        o.append(gauge(92, 486, 44, val / 100.0, col, "fng"))
        o.append(text(92, 490, str(val), 26, col, 800, anchor="middle"))
        o.append(text(92, 540, fit_px(fng.get("label", ""), 130, 12, 700), 12, col, 700, anchor="middle"))
        o.append(text(160, 452, "Last 8 days", 10.5, "#94a3b8", 500))
        hist = [int(h["value"]) for h in fng.get("history", [])][-8:]
        o.append(sparkline(160, 460, 200, 44, hist, col))
        o.append(text(160, 522, "Source: Alternative.me  ·  " + fmt_date(fng.get("date", "")), 10, "#94a3b8", 500))
        if len(hist) >= 8:
            d = hist[-1] - hist[-8]
            o.append(text(160, 538, "%+d vs 7 days ago" % d, 10.5, "#cbd5e1", 500))
    else:
        o.append(text(200, 480, "Fear & Greed unavailable", 13, "#94a3b8", 500, anchor="middle"))
    o.append('<line x1="30" y1="552" x2="370" y2="552" stroke="%s" stroke-opacity="0.2"/>' % acc)
    o.append(text(30, 570, "SPOT PRICES  ·  COINBASE", 9.5, "#64748b", 700, extra='letter-spacing="1.2"'))
    if px:
        o.append('<rect x="30" y="578" width="164" height="36" rx="9" fill="#f59e0b" fill-opacity="0.08" stroke="#f59e0b" stroke-opacity="0.35"/>')
        o.append('<rect x="206" y="578" width="164" height="36" rx="9" fill="#818cf8" fill-opacity="0.08" stroke="#818cf8" stroke-opacity="0.35"/>')
        o.append(text(42, 601, "BTC", 12, "#fbbf24", 700))
        o.append(text(182, 601, "$" + "{:,.0f}".format(float(px["btc"])), 14, "#f8fafc", 700, anchor="end"))
        o.append(text(218, 601, "ETH", 12, "#a5b4fc", 700))
        o.append(text(358, 601, "$" + "{:,.0f}".format(float(px["eth"])), 14, "#f8fafc", 700, anchor="end"))
    else:
        o.append(text(200, 601, "Spot prices unavailable", 12, "#94a3b8", 500, anchor="middle"))
    o.append(text(30, 636, "%d live MCP tools for AI agents" % mcp["crypto"], 12, "#e2e8f0", 600))
    o.append(text(370, 636, "Spot · Sentiment", 10.5, "#94a3b8", 500, anchor="end"))
    o.append(cta("Explore getcryptosimplified.com  →", acc))
    o.append('</g>')
    return "".join(o)


def hero_text() -> str:
    o = []
    o.append('<g text-anchor="middle">')
    o.append('<text x="470" y="112" font-family="%s" font-size="64" font-weight="800" fill="#f8fafc" text-anchor="middle" letter-spacing="1" filter="url(#glow)">%s</text>' % (SANS, esc("@nullnoob")))
    o.append('</g>')
    o.append(text(470, 146, "CYBER  ·  FINANCE  ·  CRYPTO", 19, "#a5f3fc", 700, anchor="middle", extra='letter-spacing="5"'))
    o.append(text(470, 174, "AI cybersecurity, market intelligence and AI-agent tooling", 15, "#e2e8f0", 500, anchor="middle"))
    o.append(text(470, 198, "Built on official public data  ·  MCP servers, REST APIs and live dashboards", 12.5, "#94a3b8", 500, anchor="middle"))
    # live pill
    o.append('<rect x="414" y="212" width="112" height="22" rx="11" fill="#052e1a" fill-opacity="0.6" stroke="#34d399" stroke-opacity="0.6"/>')
    o.append(live_dot(430, 223))
    o.append(text(442, 227, "LIVE DATA", 10.5, "#6ee7b7", 700, extra='letter-spacing="1.4"'))
    return "".join(o)


def footer_strip(st: dict, mcp: dict, stamp: str) -> str:
    total = mcp["finance"] + mcp["cyber"] + mcp["crypto"]
    o = ['<rect x="30" y="724" width="1140" height="58" rx="14" fill="#050714" fill-opacity="0.84" stroke="#312e81" stroke-opacity="0.7"/>']
    items = [("Cyber Simplified", "getcybersimplified.com", mcp["cyber"], "#22d3ee"),
             ("Finance Simplified", "getfinancesimplified.com", mcp["finance"], "#60a5fa"),
             ("Crypto Simplified", "getcryptosimplified.com", mcp["crypto"], "#c084fc")]
    x = 52
    for (name, dom, n, col) in items:
        o.append(live_dot(x + 4, 744, col))
        o.append(text(x + 16, 749, name, 13.5, "#f1f5f9", 700))
        o.append(text(x + 16, 768, "%d live MCP tools" % n, 10.5, "#94a3b8", 500))
        x += 190
    o.append('<line x1="640" y1="734" x2="640" y2="772" stroke="#312e81" stroke-opacity="0.8"/>')
    o.append(text(664, 762, str(total), 30, "#f8fafc", 800))
    o.append(text(716, 750, "live MCP tools", 12.5, "#e2e8f0", 700))
    o.append(text(716, 767, "across the trilogy", 10.5, "#94a3b8", 500))
    o.append('<line x1="880" y1="734" x2="880" y2="772" stroke="#312e81" stroke-opacity="0.8"/>')
    o.append(text(1140, 750, "IT & OT Security Consulting", 12.5, "#fde68a", 700, anchor="end"))
    o.append(text(1140, 767, "getcybersimplified.com/consulting", 10.5, "#94a3b8", 500, anchor="end"))
    credits = ("Sources: CISA KEV catalog  ·  SEC Form 4 via Finance Simplified  ·  Cboe Volatility Index: VIX [VIXCLS] via FRED, Federal Reserve Bank of St. Louis"
               "  ·  Crypto Fear & Greed Index: Alternative.me  ·  BTC/ETH spot: Coinbase")
    o.append(text(600, 797, credits, 9.5, "#64748b", 400, anchor="middle"))
    o.append(text(600, 811, stamp, 9.5, "#64748b", 400, anchor="middle"))
    return "".join(o)


# ------------------------------------------------------------------ assembly

PANEL_BOX = (0, 0, 1200, 820)


def build_panel(name: str, layers: dict, st: dict, mcp: dict, stamp: str) -> str:
    global PANEL_BOX
    path, vx, vy, vw, vh = PANELS[name]
    PANEL_BOX = (vx, vy, vw, vh)
    rng = random.Random(SEED)
    o = []
    o.append('<?xml version="1.0" encoding="UTF-8"?>')
    o.append('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="%d %d %d %d" role="img" aria-labelledby="t d">'
             % (vw, vh, vx, vy, vw, vh))
    titles = {
        "hero": ("@nullnoob: Cyber, Finance and Crypto Simplified", "Galaxy sky over a night city skyline. Live dashboard refreshed every 6 hours."),
        "cyber": ("Cyber Simplified: latest CISA Known Exploited Vulnerabilities", "Live CISA KEV catalog additions and Cyber Simplified MCP tool count."),
        "finance": ("Finance Simplified: latest SEC Form 4 filings and equity mood", "Latest SEC Form 4 insider buys and the Cboe VIX via FRED."),
        "crypto": ("Crypto Simplified: Crypto Fear and Greed Index, BTC and ETH", "Alternative.me Crypto Fear and Greed Index with Coinbase BTC and ETH spot prices."),
        "footer": ("The Simplified trilogy: live MCP tools", "Finance, Cyber and Crypto Simplified with live MCP tool counts."),
    }
    o.append('<title id="t">%s</title><desc id="d">%s</desc>' % (esc(titles[name][0]), esc(titles[name][1])))
    state = {k: v for k, v in st.items() if v is not None}
    meta = base64.b64encode(json.dumps(state, sort_keys=True).encode("utf-8")).decode("ascii")
    o.append('<metadata id="dashboard-state">%s</metadata>' % meta)
    o.append("<defs>" + sky_defs() + "</defs>")
    o.append(REDUCED)
    o.append('<rect x="%d" y="%d" width="%d" height="%d" fill="url(#sky)"/>' % (vx, vy, vw, vh))
    o.append(nebulae())
    if name == "hero":
        o.append(galaxy(random.Random(SEED + 7)))
    o.append(stars(random.Random(SEED + 3)))
    o.append(orbit())
    if name == "hero":
        o.append(shooting_stars())
    o.append(city(layers))
    if name == "footer":
        o.append(street(random.Random(SEED + 5)))
    if name == "hero":
        o.append(hero_text())
    elif name == "cyber":
        o.append(cyber_card(st, mcp))
    elif name == "finance":
        o.append(finance_card(st, mcp))
    elif name == "crypto":
        o.append(crypto_card(st, mcp))
    elif name == "footer":
        o.append(footer_strip(st, mcp, stamp))
    o.append("</svg>\n")
    return "\n".join(o)


def comparable(st: dict) -> str:
    out = {}
    for k, v in st.items():
        if k in ("generated", "stamp"):
            continue
        if isinstance(v, dict):
            out[k] = {kk: vv for kk, vv in v.items() if kk not in ("fetched", "cached")}
        else:
            out[k] = v
    return json.dumps(out, sort_keys=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--root", default=os.path.dirname(here), help="repo root that contains assets/")
    ap.add_argument("--force", action="store_true", help="rewrite even if data is unchanged")
    args = ap.parse_args()

    paths = {k: os.path.join(args.root, v[0]) for k, v in PANELS.items()}
    prev = load_previous(list(paths.values()))
    status: list = []
    st = {
        "kev": resolve("kev", get_kev, prev, status),
        "sec": resolve("sec", get_sec, prev, status),
        "vix": resolve("vix", get_vix, prev, status),
        "fng": resolve("fng", get_fng, prev, status),
        "prices": resolve("prices", get_prices, prev, status),
    }
    mcp_raw = resolve("mcp", get_mcp, prev, status)
    if mcp_raw:
        merged = dict(prev.get("mcp") or {})
        for k in ("finance", "cyber", "crypto"):
            if mcp_raw.get(k) is not None:
                merged[k] = mcp_raw[k]
        merged["fetched"] = mcp_raw.get("fetched")
        merged["cached"] = mcp_raw.get("cached", False)
        mcp_raw = merged
    st["mcp"] = mcp_raw
    for s in status:
        print(s)
    mcp = mcp_counts(mcp_raw, prev)

    have_prev_files = all(os.path.exists(p) for p in paths.values())
    if prev and have_prev_files and comparable(prev) == comparable(st) and not args.force:
        print("No data changes; panels left unchanged.")
        return 0

    now = utc_now()
    stamp_dt = now - dt.timedelta(hours=8)  # Pacific Standard Time label; date-level only
    stamp = "Updated %s  ·  refreshed every 6 hours by GitHub Actions" % now.strftime("%b %d, %Y")
    st["generated"] = now.isoformat()
    layers = build_city(random.Random(SEED))
    outputs = {}
    for name in PANELS:
        svg = build_panel(name, layers, st, mcp, stamp)
        ET.fromstring(svg.encode("utf-8"))
        outputs[name] = svg
    for name, svg in outputs.items():
        p = paths[name]
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(svg)
        os.replace(tmp, p)
        print("Wrote", p)

    k = st["kev"]
    if k:
        print("CISA KEV catalog %s, %s entries" % (k.get("version"), k.get("count")))
        for r in k["rows"]:
            print("  %s  %s  %s / %s  %s" % (r["added"], r["cve"], r["vendor"], r["product"], r["title"]))
    if st["sec"]:
        for it in st["sec"]["items"]:
            print("  SEC", it["date"], it["who"], it["shares"], it["ticker"])
    if st["vix"]:
        print("VIX close (Cboe via FRED): %.2f on %s" % (st["vix"]["value"], st["vix"]["date"]))
    if st["fng"]:
        print("Crypto Fear & Greed (Alternative.me): %s %s (%s)" % (st["fng"]["value"], st["fng"]["label"], st["fng"]["date"]))
    if st["prices"]:
        print("Coinbase spot: BTC $%.2f  ETH $%.2f" % (st["prices"]["btc"], st["prices"]["eth"]))
    print("MCP tools:", mcp, "total", sum(mcp.values()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
