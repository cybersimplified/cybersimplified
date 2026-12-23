#!/usr/bin/env python3
"""update_dashboard.py - refresh the live dashboard sections of the profile README.

Zero third-party dependencies (Python 3.9+ standard library only).

Sources (all public, read-only requests):
  Cyber Simplified
    - https://getcybersimplified.com/data/kev.json           latest CISA KEV additions
    - https://getcybersimplified.com/data/ics.json           latest CISA ICS advisories
    - https://getcybersimplified.com/changelog/              recent site updates
    - homepage, /api/health and key data feeds               live status probes
  Finance Simplified
    - https://getfinancesimplified.com/feeds/congress.xml    latest Congress STOCK Act filings
    - https://getfinancesimplified.com/feeds/insider-buys.xml latest insider open-market buys
    - https://getfinancesimplified.com/changelog             recent site updates
    - https://getfinancesimplified.com/llms.txt              dataset / endpoint scale
    - https://getfinancesimplified.com/api/mcp (tools/list)  live read-only MCP tool count

Graceful fallback: if a source cannot be fetched or parsed, the previously published
content for that part of the dashboard is kept (with a note showing its last good
time), so a temporary site restart never blanks the profile or fails the workflow.
The script exits 0 unless README.md itself is missing or has broken markers.

All timestamps are rendered in Pacific Time (America/Los_Angeles).
"""
from __future__ import annotations

import datetime as dt
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from zoneinfo import ZoneInfo

PT = ZoneInfo("America/Los_Angeles")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.environ.get("README_PATH", os.path.join(ROOT, "README.md"))
STATE = os.environ.get("STATE_PATH", os.path.join(ROOT, "data", "dashboard-state.json"))
TIMEOUT = float(os.environ.get("FETCH_TIMEOUT", "25"))
RETRIES = int(os.environ.get("FETCH_RETRIES", "3"))
RETRY_DELAY = float(os.environ.get("FETCH_RETRY_DELAY", "4"))
UA = "cybersimplified-profile-dashboard/1.0 (+https://github.com/cybersimplified/cybersimplified)"
MAX_BYTES = 8 * 1024 * 1024
TICK = chr(96)

CS = "https://getcybersimplified.com"
FS = "https://getfinancesimplified.com"

MARKERS = {
    "cyber": ("<!-- CYBER-DASHBOARD:START -->", "<!-- CYBER-DASHBOARD:END -->"),
    "finance": ("<!-- FINANCE-DASHBOARD:START -->", "<!-- FINANCE-DASHBOARD:END -->"),
}
PART_RE = re.compile(r"<!-- PART:([a-z0-9-]+):START -->(.*?)<!-- PART:\1:END -->", re.S)
STALE_NOTE = "\n\n_Live refresh unavailable"


def fmt_pt(t):
    t = t.astimezone(PT)
    return t.strftime("%b ") + str(t.day) + t.strftime(", %Y ") + t.strftime("%I:%M %p").lstrip("0") + " PT"


def fetch(url):
    """GET url; returns (status, body, seconds). status is None on network error/timeout."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    start = time.monotonic()
    status, body = None, b""
    for attempt in range(RETRIES + 1):
        status, body = _fetch_once(req)
        if status is not None and status < 500 and status != 429:
            break
        if attempt < RETRIES:
            time.sleep(RETRY_DELAY * (attempt + 1))
    return status, body, time.monotonic() - start


def _fetch_once(req):
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            body = r.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise ValueError("response too large")
            return r.status, body
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:
        return None, b""


def post_jsonrpc(url, payload):
    """POST one JSON-RPC request; returns (status, body, content_type).

    A single attempt on purpose: MCP endpoints are rate limited, and the caller
    falls back to the previously published value when the live call fails.
    """
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "User-Agent": UA,
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            body = r.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                return r.status, b"", ""
            return r.status, body, r.headers.get("Content-Type", "") or ""
    except urllib.error.HTTPError as e:
        return e.code, b"", ""
    except Exception:
        return None, b"", ""


def parse_jsonrpc(body):
    """Decode a JSON-RPC response sent as plain JSON or as Server-Sent Events (data: lines)."""
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        pass
    messages = []
    for chunk in re.split(r"\r?\n\r?\n", text):
        data = "\n".join(line[5:].lstrip() for line in chunk.splitlines() if line.startswith("data:"))
        if not data:
            continue
        try:
            messages.append(json.loads(data))
        except ValueError:
            continue
    for msg in messages:
        if isinstance(msg, dict) and ("result" in msg or "error" in msg):
            return msg
    return None


MCP_COUNT_RE = re.compile(r"\|\s*Read-only MCP tools for AI agents\s*\|\s*(\d+)\s*\|")


def live_mcp_tool_count(url):
    """Count tools returned by a live MCP tools/list call, or None if unavailable.

    Follows nextCursor pagination (bounded) and returns None for errors, empty
    lists or incomplete pagination so a bad response never publishes 0.
    """
    total, cursor = 0, None
    for _ in range(5):
        params = {"cursor": cursor} if cursor else {}
        status, body, _ = post_jsonrpc(url, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params})
        if status != 200:
            return None
        msg = parse_jsonrpc(body)
        if not isinstance(msg, dict) or "error" in msg:
            return None
        result = msg.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return None
        total += len(result["tools"])
        cursor = result.get("nextCursor")
        if not cursor:
            return total if total > 0 else None
    return None


def previous_mcp_tool_count(previous):
    """Read the MCP tool count last published in the finance-scale part of README.md."""
    m = MCP_COUNT_RE.search(previous or "")
    if not m:
        return None
    n = int(m.group(1))
    return n if n > 0 else None


def md(text, limit=110):
    """Make untrusted feed text safe inside a Markdown table cell."""
    text = html.unescape(str(text or ""))
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"[\x00-\x1f\x7f]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    text = text.replace("\\", "\\\\")
    for ch in "|[]" + TICK + "*_<>":
        text = text.replace(ch, "\\" + ch)
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "\u2026"
    return text


def safe_link(url, allowed_hosts):
    url = str(url or "").strip()
    m = re.match(r"^https://([a-z0-9.-]+)(/[^\s()<>\"']*)?$", url)
    if not m or m.group(1) not in allowed_hosts:
        return None
    return url


def load_state():
    try:
        with open(STATE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(state):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")
    os.replace(tmp, STATE)


def existing_parts(readme, section):
    start, end = MARKERS[section]
    i, j = readme.find(start), readme.find(end)
    if i < 0 or j < 0 or j < i:
        raise SystemExit("README.md is missing or has misordered markers for the %s dashboard" % section)
    block = readme[i + len(start): j]
    return dict((m.group(1), m.group(2).strip("\n")) for m in PART_RE.finditer(block))


def part(name, body):
    return "<!-- PART:%s:START -->\n%s\n<!-- PART:%s:END -->" % (name, body.strip(), name)


def resolve(name, fresh, old, state, stamp, log):
    """Use fresh content when available; otherwise keep the previous good content."""
    if fresh is not None:
        state[name] = {"updated_pt": stamp}
        log.append("  %s: updated" % name)
        return part(name, fresh)
    prev = old.get(name)
    if prev and prev.startswith("_Live data is temporarily unavailable"):
        prev = None
    if prev:
        last = state.get(name, {}).get("updated_pt")
        if STALE_NOTE in prev:
            prev = prev.split(STALE_NOTE)[0]
        note = "%s at %s; showing the last good data" % (STALE_NOTE, stamp)
        note += " from %s._" % last if last else "._"
        log.append("  %s: kept previous content" % name)
        return part(name, prev + note)
    log.append("  %s: no data yet" % name)
    return part(name, "_Live data is temporarily unavailable (checked %s). Please check back soon._" % stamp)


# ---------------------------------------------------------------- cyber
def cs_threat_intel():
    status, body, _ = fetch(CS + "/data/kev.json")
    if status != 200:
        return None
    try:
        kev = json.loads(body)
        rows = [r for r in kev["v"] if isinstance(r, list) and len(r) >= 7]
    except Exception:
        return None
    if not rows:
        return None
    rows.sort(key=lambda r: str(r[4]), reverse=True)
    lines = [
        "**CISA Known Exploited Vulnerabilities:** {:,} catalog entries (catalog version {}).".format(
            int(kev.get("count", len(rows))), md(kev.get("catalogVersion", "n/a"), 20)),
        "",
        "| Added to KEV | CVE | Vendor / product | Vulnerability | Ransomware use |",
        "|---|---|---|---|---|",
    ]
    for r in rows[:5]:
        cve = md(r[0], 24)
        link = "[%s](%s/cve/%s/)" % (cve, CS, cve) if re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(r[0])) else cve
        ransom = "Known" if str(r[6]) in ("1", "Known", "known", "True") else "Unknown"
        lines.append("| %s | %s | %s / %s | %s | %s |" % (md(r[4], 12), link, md(r[1], 30), md(r[2], 40), md(r[3], 80), ransom))

    s2, b2, _ = fetch(CS + "/data/ics.json")
    if s2 == 200:
        try:
            ics = json.loads(b2).get("items", [])
            ics = sorted(ics, key=lambda x: str(x.get("date", "")), reverse=True)[:3]
            if ics:
                lines += ["", "**Latest CISA ICS / OT advisories:**", ""]
                for it in ics:
                    url = safe_link(it.get("url"), ("www.cisa.gov", "cisa.gov"))
                    vendor, name = str(it.get("vendor", "")).strip(), str(it.get("title", "")).strip()
                    label = name if name.lower().startswith(vendor.lower()) else (vendor + " " + name).strip()
                    title = md(("%s - %s" % (it.get("id", ""), label)).strip(" -"), 100)
                    cvss = it.get("cvss")
                    extra = " (CVSS %s)" % cvss if isinstance(cvss, (int, float)) else ""
                    date = md(str(it.get("date", ""))[:10], 12)
                    lines.append("- %s - " % date + ("[%s](%s)" % (title, url) if url else title) + extra)
        except Exception:
            pass
    lines += ["", "More: [CISA KEV catalog on Cyber Simplified](%s/cve/kev/) - [Datasets](%s/datasets/)" % (CS, CS)]
    return "\n".join(lines)


def cs_status(stamp):
    probes = [
        ("Homepage", CS + "/"),
        ("API health", CS + "/api/health"),
        ("CISA KEV dataset", CS + "/data/kev.json"),
        ("ICS advisories dataset", CS + "/data/ics.json"),
        ("Hunting query catalog", CS + "/data/feeds/hunt/meta.json"),
    ]
    results = []
    for label, url in probes:
        status, body, secs = fetch(url)
        ok = status == 200
        if label == "API health" and ok:
            try:
                ok = bool(json.loads(body).get("ok"))
            except Exception:
                ok = False
        results.append((label, url, status, ok, secs))
    if not any(r[3] for r in results):
        return None  # everything unreachable: keep the previous snapshot
    lines = ["| Service | Status | HTTP | Response |", "|---|---|---|---|"]
    for label, url, status, ok, secs in results:
        icon = "Operational" if ok else "Degraded / unreachable"
        code = str(status) if status is not None else "timeout"
        lines.append("| [%s](%s) | %s | %s | %s ms |" % (label, url, icon, code, format(secs * 1000, ",.0f")))
    up = sum(1 for r in results if r[3])
    lines += ["", "**%d/%d** checked endpoints healthy - probed %s - [Platform status monitor](%s/status/)" % (up, len(results), stamp, CS)]
    return "\n".join(lines)


def cs_changelog():
    status, body, _ = fetch(CS + "/changelog/")
    if status != 200:
        return None
    page = body.decode("utf-8", "replace")
    entries = []
    for h in re.findall(r"<h2[^>]*>(.*?)</h2>", page, flags=re.S):
        text = html.unescape(re.sub(r"<[^>]+>", "", h)).strip()
        m = re.search(r"(\d{4}-\d{2}-\d{2})", text)
        date = m.group(1) if m else ""
        title = text
        if m:
            title = (text[: m.start()] + text[m.end():]).strip()
        title = re.sub(r"^\s*(PT\s*)?[\u2014\u2013-]\s*", "", title).strip()
        title = re.sub(r"\s+PT\s*[\u2014\u2013-]\s*", " - ", title)
        if title:
            entries.append((date, title))
    if not entries:
        return None
    lines = ["- **%s** - %s" % (md(d, 12), md(t, 140)) if d else "- %s" % md(t, 140) for d, t in entries[:6]]
    lines += ["", "Full history: [Cyber Simplified changelog](%s/changelog/)" % CS]
    return "\n".join(lines)


# ---------------------------------------------------------------- finance
def rss_items(url):
    status, body, _ = fetch(url)
    if status != 200:
        return None
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    items = []
    for it in root.iter("item"):
        items.append({
            "title": (it.findtext("title") or "").strip(),
            "link": (it.findtext("link") or "").strip(),
            "date": (it.findtext("pubDate") or "").strip(),
            "desc": (it.findtext("description") or "").strip(),
        })
    return items


def fmt_rss_date(s):
    for fmt in ("%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %Z"):
        try:
            return dt.datetime.strptime(s, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    m = re.search(r"\d{4}-\d{2}-\d{2}", s)
    return m.group(0) if m else s[:16]


def fs_filings():
    congress = rss_items(FS + "/feeds/congress.xml")
    insiders = rss_items(FS + "/feeds/insider-buys.xml")
    if not congress and not insiders:
        return None
    lines = []
    hosts = ("getfinancesimplified.com",)
    for label, items in (("**Latest Congress STOCK Act disclosures**", congress),
                         ("**Latest corporate insider open-market buys (SEC Form 4)**", insiders)):
        if not items:
            continue
        if lines:
            lines.append("")
        lines += [label, "", "| Published | Filing |", "|---|---|"]
        for it in items[:5]:
            link = safe_link(it["link"], hosts)
            # Insider feed titles repeat across transactions; the description carries shares and dates.
            text = it["desc"] if (items is insiders and it.get("desc")) else it["title"]
            title = md(text, 150)
            lines.append("| %s | %s |" % (md(fmt_rss_date(it["date"]), 16), "[%s](%s)" % (title, link) if link else title))
    lines += ["", "More: [Congress trades feed](%s/feeds/congress.xml) - [Insider buys feed](%s/feeds/insider-buys.xml)" % (FS, FS)]
    return "\n".join(lines)


def fs_scale(previous=None):
    status, body, _ = fetch(FS + "/llms.txt")
    if status != 200:
        return None
    text = body.decode("utf-8", "replace")
    endpoints = sorted(set(re.findall(r"/api/v1/[a-z0-9/_-]+", text)))
    # MCP tools are counted from the live MCP server (tools/list), not from the
    # llms.txt tool list, which can lag behind newly added tools. If the live
    # call fails (timeout, 429, 5xx, bad response), keep the count already
    # published in README.md rather than falling back to llms.txt or writing 0.
    mcp_count = live_mcp_tool_count(FS + "/api/mcp")
    if mcp_count is None:
        mcp_count = previous_mcp_tool_count(previous)
    if not endpoints and not mcp_count:
        return None
    lines = ["| Measure | Count |", "|---|---|"]
    if endpoints:
        lines.append("| Documented public REST API endpoints (under /api/v1/) | %d |" % len(endpoints))
    if mcp_count:
        lines.append("| Read-only MCP tools for AI agents | %d |" % mcp_count)
    feeds = len(set(re.findall(r"/feeds/[a-z-]+\.xml", text)))
    if feeds:
        lines.append("| Public RSS filing feeds | %d |" % feeds)
    lines += ["", "Coverage: Congress STOCK Act trades (House and Senate), SEC Form 4 insider trades, 13F fund holdings, "
              "lobbying and federal contracts, from official US sources.", "",
              "Details: [Finance Simplified for AI agents (llms.txt)](%s/llms.txt) - [API docs](%s/api-docs)" % (FS, FS)]
    return "\n".join(lines)


def fs_changelog():
    status, body, _ = fetch(FS + "/changelog")
    if status != 200:
        return None
    page = body.decode("utf-8", "replace")
    entries = []
    for m in re.finditer(r'<time[^>]*dateTime="(\d{4}-\d{2}-\d{2})"[^>]*>.*?</time>\s*<div>\s*<p[^>]*>(.*?)</p>', page, flags=re.S):
        title = html.unescape(re.sub(r"<[^>]+>", " ", m.group(2)))
        title = re.sub(r"\s+", " ", title).strip()
        if title:
            entries.append((m.group(1), title))
    for tag in ("h2", "h3", "h4"):
        if entries:
            break
        for h in re.findall(r"<%s[^>]*>(.*?)</%s>" % (tag, tag), page, flags=re.S):
            text = html.unescape(re.sub(r"<[^>]+>", " ", h))
            text = re.sub(r"\s+", " ", text).strip()
            m = re.search(r"(\d{4}-\d{2}-\d{2})", text)
            if m and len(text) > 12:
                entries.append((m.group(1), (text[: m.start()] + text[m.end():]).strip(" \u2014\u2013-\u00b7")))
        if entries:
            break
    if not entries:
        stripped = re.sub(r"<script.*?<\/script>|<style.*?</style>", "", page, flags=re.S)
        text = html.unescape(re.sub(r"<[^>]+>", "\n", stripped))
        toks = [t.strip() for t in text.split("\n") if t.strip()]
        for i, t in enumerate(toks):
            m = re.fullmatch(r"(\d{4}-\d{2}-\d{2})\s*[\u2014\u2013\u00b7-]?\s*(.*)", t)
            if not m:
                continue
            title = m.group(2).strip()
            if not title and i + 1 < len(toks):
                title = toks[i + 1]
            if len(title) >= 8:
                entries.append((m.group(1), title))
    entries = [(d, t) for d, t in entries if t and t.lower() not in ("changelog", "what's new")]
    if not entries:
        return None
    lines = ["- **%s** - %s" % (md(d, 12), md(t, 140)) for d, t in entries[:6]]
    lines += ["", "Full history: [Finance Simplified changelog](%s/changelog)" % FS]
    return "\n".join(lines)


def fs_site_status(stamp):
    status, _, secs = fetch(FS + "/")
    if status == 200:
        return "Site reachable (HTTP 200, %s ms) - checked %s" % (format(secs * 1000, ",.0f"), stamp)
    code = "HTTP %s" % status if status is not None else "timeout"
    return "Site not responding to the automated check (%s) - checked %s" % (code, stamp)


# ---------------------------------------------------------------- main
def build():
    with open(README, encoding="utf-8") as f:
        readme = f.read()
    state = load_state()
    stamp = fmt_pt(dt.datetime.now(PT))
    log = []

    old_c = existing_parts(readme, "cyber")
    log.append("Cyber Simplified:")
    cyber = [
        "_Last refreshed %s. Auto-updated every 6 hours by GitHub Actions from public Cyber Simplified data._" % stamp,
        "",
        "#### Threat intel highlights",
        "",
        resolve("cyber-threat-intel", cs_threat_intel(), old_c, state, stamp, log),
        "",
        "#### Live service status",
        "",
        resolve("cyber-status", cs_status(stamp), old_c, state, stamp, log),
        "",
        "#### Recent Cyber Simplified updates",
        "",
        resolve("cyber-changelog", cs_changelog(), old_c, state, stamp, log),
    ]

    old_f = existing_parts(readme, "finance")
    log.append("Finance Simplified:")
    finance = [
        "_Last refreshed %s. Auto-updated every 6 hours by GitHub Actions from public Finance Simplified data._" % stamp,
        "",
        fs_site_status(stamp),
        "",
        "#### Latest Congress and insider filings",
        "",
        resolve("finance-filings", fs_filings(), old_f, state, stamp, log),
        "",
        "#### Dataset and platform scale",
        "",
        resolve("finance-scale", fs_scale(old_f.get("finance-scale")), old_f, state, stamp, log),
        "",
        "#### Recent Finance Simplified updates",
        "",
        resolve("finance-changelog", fs_changelog(), old_f, state, stamp, log),
    ]

    new = readme
    for section, content in (("cyber", cyber), ("finance", finance)):
        start, end = MARKERS[section]
        i, j = new.find(start), new.find(end)
        new = new[: i + len(start)] + "\n" + "\n".join(content).strip() + "\n" + new[j:]

    if new != readme:
        with open(README, "w", encoding="utf-8") as f:
            f.write(new)
        log.append("README.md updated")
    else:
        log.append("README.md unchanged")
    save_state(state)
    print("\n".join(log))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(build())
    except SystemExit:
        raise
    except Exception as e:  # never break the scheduled workflow on unexpected data
        print("update_dashboard.py: unexpected error, README left unchanged: %r" % (e,), file=sys.stderr)
        sys.exit(0)
