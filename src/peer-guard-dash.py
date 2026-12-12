#!/usr/bin/env python3
"""peer-guard dashboard: a desktop window (GTK 4) over peer-guard's report.

It reads /var/lib/peer-guard/report.json, which every pass rewrites, and
refreshes on its own. Ban, unban, allow and "run a pass now" go through
`peer-guard` with pkexec, so your desktop asks for your password each time.
No web server, no network port: everything stays on this machine.

  peer-guard-dash [--report PATH]
"""
import datetime
import json
import math
import os
import shutil
import sys
import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Gdk, Gio, GLib, Gtk, Pango, PangoCairo  # noqa: E402

VERSION = "1.0.0"
REPORT = os.environ.get("PEER_GUARD_REPORT", "/var/lib/peer-guard/report.json")
CLI = os.environ.get("PEER_GUARD_CLI", "/opt/peer-guard/src/peer-guard.py")  # the path polkit knows
PASS_EVERY = 300

# Palette: charcoal, burnt orange, sea teal, hairline greys.
BG = (0.105, 0.118, 0.114)
PANEL = (0.129, 0.145, 0.141)
LINE = (0.215, 0.240, 0.233)
GRID = (0.180, 0.200, 0.195)
TEXT = (0.800, 0.820, 0.810)
DIM = (0.500, 0.530, 0.520)
ORANGE = (0.957, 0.588, 0.196)
ORANGE_D = (0.760, 0.400, 0.110)
TEAL = (0.380, 0.780, 0.690)
TEAL_D = (0.230, 0.500, 0.450)
RULE_COLORS = {
    "misbehaving": ORANGE, "wrong_chain": ORANGE_D, "watch_subnet": (0.980, 0.760, 0.420),
    "subnet": TEAL, "listener": TEAL_D, "silent": (0.330, 0.620, 0.580), "churn": (0.560, 0.600, 0.590),
    "conn_flood": (0.700, 0.720, 0.710), "manual": (0.420, 0.450, 0.440), "stale_out": (0.300, 0.330, 0.320),
}

CSS = """
window, .pg-root { background-color: #1b1e1d; color: #ccd1cf; }
.pg-title { font-size: 15pt; font-weight: 300; letter-spacing: 6px; color: #f49632; }
.pg-sub { color: #7f8784; font-size: 9pt; letter-spacing: 1px; }
.pg-chip { border: 1px solid #37403d; border-radius: 2px; padding: 2px 8px; color: #9aa39f; font-size: 8.5pt; letter-spacing: 1px; }
.pg-chip.on { border-color: #61c7b0; color: #61c7b0; }
.pg-chip.warn { border-color: #f49632; color: #f49632; }
button.pg-btn { background: #212524; border: 1px solid #37403d; border-radius: 2px; color: #ccd1cf; padding: 4px 12px; box-shadow: none; }
button.pg-btn:hover { border-color: #f49632; color: #f49632; }
button.pg-small { background: transparent; border: 1px solid #37403d; border-radius: 2px; color: #9aa39f; padding: 0 8px; min-height: 20px; font-size: 8.5pt; box-shadow: none; }
button.pg-small:hover { border-color: #f49632; color: #f49632; }
button.pg-small.teal:hover { border-color: #61c7b0; color: #61c7b0; }
notebook > header { background: #1b1e1d; border-bottom: 1px solid #37403d; }
notebook > header tab { padding: 4px 14px; color: #7f8784; font-size: 8.5pt; letter-spacing: 2px; border: none; }
notebook > header tab:checked { color: #f49632; box-shadow: inset 0 -2px #f49632; }
notebook > stack { background: #212524; }
list.pg-table { background: #212524; }
list.pg-table row { padding: 3px 10px; border-bottom: 1px solid #2a2f2d; }
list.pg-table row:hover { background: #262b29; }
.pg-head { color: #7f8784; font-size: 8pt; letter-spacing: 2px; padding: 6px 10px; background: #1e2221; border-bottom: 1px solid #37403d; }
.pg-cell { font-family: monospace; font-size: 9pt; color: #c3c9c6; }
.pg-cell.dim { color: #7f8784; }
.pg-cell.orange { color: #f49632; }
.pg-cell.teal { color: #61c7b0; }
.pg-bar { background: #1e2221; border-top: 1px solid #37403d; padding: 6px 12px; }
entry.pg-entry:focus-within { border-color: #f49632; outline: none; }
entry.pg-entry, spinbutton, dropdown > button { background: #1b1e1d; color: #ccd1cf; border: 1px solid #37403d; border-radius: 2px; box-shadow: none; }
.pg-msg { color: #61c7b0; font-family: monospace; font-size: 9pt; }
.pg-msg.err { color: #f49632; }
.pg-empty { color: #7f8784; font-size: 11pt; letter-spacing: 1px; }
"""


# ── drawing helpers ──────────────────────────────────────────────────────────

def rgb(cr, c, a=1.0):
    cr.set_source_rgba(c[0], c[1], c[2], a)


def text(cr, x, y, s, size=8, color=TEXT, alpha=1.0, align="left", weight="", family="Sans", spacing=0.0, valign="top"):
    layout = PangoCairo.create_layout(cr)
    layout.set_font_description(Pango.FontDescription.from_string(f"{family} {weight} {size}".replace("  ", " ")))
    layout.set_text(str(s), -1)
    if spacing:
        attrs = Pango.AttrList()
        attrs.insert(Pango.attr_letter_spacing_new(int(spacing * Pango.SCALE)))
        layout.set_attributes(attrs)
    w, h = layout.get_pixel_size()
    if align == "center":
        x -= w / 2
    elif align == "right":
        x -= w
    if valign == "middle":
        y -= h / 2
    elif valign == "bottom":
        y -= h
    rgb(cr, color, alpha)
    cr.move_to(x, y)
    PangoCairo.show_layout(cr, layout)
    cr.new_path()
    return w, h


def panel(cr, w, h, title="", sub=""):
    rgb(cr, PANEL)
    cr.rectangle(0, 0, w, h)
    cr.fill()
    rgb(cr, LINE)
    cr.set_line_width(1)
    cr.rectangle(0.5, 0.5, w - 1, h - 1)
    cr.stroke()
    if title:
        rgb(cr, ORANGE)
        cr.rectangle(14, 17, 6, 6)
        cr.fill()
        tw, _ = text(cr, 26, 13, title.upper(), 7.5, TEXT, spacing=2.2)
        if sub:
            text(cr, 26 + tw + 12, 13, sub, 7.5, DIM, spacing=1)


def short(n):
    n = float(n)
    if n >= 1e6:
        return f"{n / 1e6:.1f}M"
    if n >= 1e4:
        return f"{n / 1e3:.0f}k"
    return f"{int(n)}"


def ago(ts):
    s = max(0, int(time.time()) - int(ts or 0))
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{s // 60} min"
    if s < 172800:
        return f"{s // 3600} h"
    return f"{s // 86400} d"


def kb(n):
    n = int(n or 0)
    return f"{n / 1048576:.1f} MB" if n >= 1048576 else f"{n // 1024} KB"


def utc(ts, fmt="%m-%d %H:%M"):
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime(fmt)


# ── chart widgets ────────────────────────────────────────────────────────────

class Chart(Gtk.DrawingArea):
    def __init__(self, height, width=-1, hexpand=True):
        super().__init__()
        self.rep = {}
        self.set_content_height(height)
        if width > 0:
            self.set_content_width(width)
        self.set_hexpand(hexpand)
        self.set_draw_func(self._draw)

    def update(self, rep):
        self.rep = rep or {}
        self.queue_draw()

    def _draw(self, area, cr, w, h):
        try:
            self.draw(cr, w, h)
        except Exception as e:  # a bad report must not take the window down
            panel(cr, w, h, "error")
            text(cr, 14, 40, f"{type(e).__name__}: {e}", 8, ORANGE)


class BansPerDay(Chart):
    DAYS = 14

    def draw(self, cr, w, h):
        panel(cr, w, h, "bans per day", f"last {self.DAYS} days")
        per = self.rep.get("per_day", {})
        today = datetime.datetime.now(datetime.timezone.utc).date()
        days = [today - datetime.timedelta(days=i) for i in range(self.DAYS - 1, -1, -1)]
        vals = [sum(v for k, v in per.get(d.isoformat(), {}).items() if k != "stale_out") for d in days]
        top = max(5, max(vals) if vals else 0)
        top = int(math.ceil(top / 5.0) * 5)
        x0, y0, x1, y1 = 40, 40, w - 14, h - 26
        for i in range(6):
            y = y1 - (y1 - y0) * i / 5
            rgb(cr, GRID)
            cr.set_line_width(1)
            cr.move_to(x0, int(y) + 0.5)
            cr.line_to(x1, int(y) + 0.5)
            cr.stroke()
            text(cr, x0 - 8, y, top * i // 5, 7, DIM, align="right", valign="middle", family="Monospace")
        n = len(days)
        slot = (x1 - x0) / n
        bw = max(6, slot * 0.46)
        for i, (d, v) in enumerate(zip(days, vals)):
            cx = x0 + slot * (i + 0.5)
            bx = cx - bw / 2
            # the track: hairline stripes up to the top
            rgb(cr, TEAL_D, 0.35)
            cr.set_line_width(1)
            cr.rectangle(int(bx) + 0.5, y0 + 0.5, int(bw), (y1 - y0))
            cr.stroke()
            for yy in range(int(y0) + 4, int(y1), 4):
                rgb(cr, TEAL_D, 0.16)
                cr.move_to(bx + 2, yy + 0.5)
                cr.line_to(bx + bw - 2, yy + 0.5)
                cr.stroke()
            if v:
                fh = (y1 - y0) * v / top
                for yy in range(int(y1 - fh), int(y1), 3):
                    a = 0.55 + 0.45 * (yy - (y1 - fh)) / max(fh, 1)
                    rgb(cr, ORANGE, a)
                    cr.rectangle(bx + 1, yy, bw - 1, 2)
                    cr.fill()
                rgb(cr, ORANGE)
                cr.rectangle(bx - 1, y1 - fh - 1, bw + 2, 2)
                cr.fill()
                text(cr, cx, y1 - fh - 14, v, 7, ORANGE, align="center", family="Monospace")
            if i % 2 == (n - 1) % 2:
                text(cr, cx, y1 + 8, d.strftime("%m·%d"), 6.5, DIM, align="center", family="Monospace")


class Gauges(Chart):
    def draw(self, cr, w, h):
        panel(cr, w, h, "now")
        rep = self.rep
        nodes = [n for n in rep.get("nodes", []) if n.get("ok")]
        peers = sum((n.get("connections_in") or 0) + (n.get("connections_out") or 0) for n in nodes)
        fw = rep.get("firewall", {})
        lim = rep.get("limits", {}).get("per_day", 200)
        items = [
            (len(rep.get("bans", [])), max(1, len(rep.get("bans", [])) + 20), "ACTIVE BANS", "on the nodes"),
            (peers, max(1, 125 * max(1, len(nodes))), "PEERS", f"{len(nodes)} node{'s' if len(nodes) != 1 else ''} up"),
            (rep.get("bans_today", 0), lim, "BANS TODAY", f"of {lim} allowed"),
        ]
        if fw.get("enabled"):
            items.append((len(fw.get("rules", [])), fw.get("max_rules", 64), "FIREWALL", f"{fw.get('scope')} blocks"))
        n = len(items)
        r = min((w - 40) / n / 2 - 14, (h - 70) / 2)
        for i, (v, cap, label, sub) in enumerate(items):
            cx = 20 + (w - 40) * (i + 0.5) / n
            cy = 38 + r + 6
            frac = max(0.0, min(1.0, float(v) / cap)) if cap else 0
            cr.set_line_width(1)
            rgb(cr, LINE)
            cr.arc(cx, cy, r, 0, 2 * math.pi)
            cr.stroke()
            rgb(cr, GRID)
            cr.arc(cx, cy, r - 7, 0, 2 * math.pi)
            cr.stroke()
            for k in range(60):
                a = -math.pi / 2 + 2 * math.pi * k / 60
                rr = r + (4 if k % 5 == 0 else 2)
                rgb(cr, DIM, 0.35)
                cr.move_to(cx + math.cos(a) * (r + 1.5), cy + math.sin(a) * (r + 1.5))
                cr.line_to(cx + math.cos(a) * rr, cy + math.sin(a) * rr)
                cr.stroke()
            if frac > 0:
                a0, a1 = -math.pi / 2, -math.pi / 2 + 2 * math.pi * max(frac, 0.015)
                cr.set_line_width(3)
                rgb(cr, ORANGE)
                cr.arc(cx, cy, r - 3.5, a0, a1)
                cr.stroke()
                rgb(cr, ORANGE, 0.18)
                cr.set_line_width(9)
                cr.arc(cx, cy, r - 3.5, a0, a1)
                cr.stroke()
                rgb(cr, TEXT)
                cr.arc(cx + math.cos(a1) * (r - 3.5), cy + math.sin(a1) * (r - 3.5), 2.2, 0, 2 * math.pi)
                cr.fill()
            text(cr, cx, cy - 4, short(v), max(14, r / 2.6), TEXT, align="center", valign="middle", weight="Light")
            text(cr, cx, cy + r / 3.2, sub, 6.5, DIM, align="center", valign="middle")
            text(cr, cx, cy + r + 12, label, 7, TEXT, align="center", spacing=2)


class NodeCards(Chart):
    def draw(self, cr, w, h):
        panel(cr, w, h, "nodes", "peers · last 24 h")
        nodes = self.rep.get("nodes", [])
        hist = self.rep.get("history", [])
        if not nodes:
            text(cr, 14, 44, "no nodes in the report", 8, DIM)
            return
        ch = (h - 40) / len(nodes)
        bans = {}
        for b in self.rep.get("bans", []):
            bans[b["node"]] = bans.get(b["node"], 0) + 1
        for i, n in enumerate(nodes):
            y = 36 + ch * i
            ok = n.get("ok")
            rgb(cr, TEAL if ok else ORANGE)
            cr.arc(20, y + 9, 3, 0, 2 * math.pi)
            cr.fill()
            text(cr, 30, y + 2, f"{n.get('name', '').upper()}", 7.5, TEXT, spacing=1.6)
            text(cr, w - 14, y + 2, n.get("key", ""), 7, DIM, align="right", family="Monospace")
            if ok:
                sv = (n.get("subversion") or "").strip("/")
                text(cr, 30, y + 18, f"{sv}", 7, DIM, family="Monospace")
                text(cr, 30, y + 32, f"tip {n.get('tip', 0):,}", 7.5, ORANGE, family="Monospace")
                stats = f"in {n.get('connections_in', 0)}  out {n.get('connections_out', 0)}  bans {bans.get(n['key'], 0)}"
                text(cr, w - 14, y + 32, stats, 7.5, TEXT, align="right", family="Monospace")
            else:
                text(cr, 30, y + 20, "not answering", 8, ORANGE)
                for note in n.get("notes", [])[:1]:
                    text(cr, 30, y + 34, note[:60], 6.5, DIM)
            # sparkline: total peers over the last 24 h
            pts = [(hh["t"], hh["nodes"].get(n["key"], {})) for hh in hist[-288:]]
            pts = [(t, v.get("in", 0) + v.get("out", 0)) for t, v in pts if v.get("ok")]
            sx0, sx1, sy0, sy1 = 30, w - 14, y + 52, y + ch - 8
            rgb(cr, GRID)
            cr.set_line_width(1)
            cr.move_to(sx0, int(sy1) + 0.5)
            cr.line_to(sx1, int(sy1) + 0.5)
            cr.stroke()
            if len(pts) >= 2 and sy1 - sy0 > 8:
                t0, t1 = pts[0][0], max(pts[-1][0], pts[0][0] + 1)
                vmax = max(4, max(v for _, v in pts))
                cr.set_line_width(1.2)
                rgb(cr, ORANGE)
                for j, (t, v) in enumerate(pts):
                    x = sx0 + (sx1 - sx0) * (t - t0) / (t1 - t0)
                    yv = sy1 - (sy1 - sy0) * v / vmax
                    cr.line_to(x, yv) if j else cr.move_to(x, yv)
                cr.stroke_preserve()
                cr.line_to(sx1, sy1)
                cr.line_to(sx0, sy1)
                cr.close_path()
                rgb(cr, ORANGE, 0.07)
                cr.fill()


class PeerWaves(Chart):
    HOURS = 48

    def draw(self, cr, w, h):
        panel(cr, w, h, "peers and bans", f"last {self.HOURS} h · teal incoming · orange outgoing · ticks bans")
        hist = self.rep.get("history", [])
        now = time.time()
        t0 = now - self.HOURS * 3600
        x0, y0, x1, y1 = 40, 44, w - 16, h - 52
        bt = h - 40
        pts = [hh for hh in hist if hh["t"] >= t0]
        vmax = 8
        for hh in pts:
            for v in hh["nodes"].values():
                if v.get("ok"):
                    vmax = max(vmax, v.get("in", 0), v.get("out", 0))
        vmax = int(math.ceil(vmax / 4.0) * 4)
        for i in range(5):
            y = y1 - (y1 - y0) * i / 4
            rgb(cr, GRID)
            cr.set_line_width(1)
            cr.move_to(x0, int(y) + 0.5)
            cr.line_to(x1, int(y) + 0.5)
            cr.stroke()
            text(cr, x0 - 8, y, vmax * i // 4, 7, DIM, align="right", valign="middle", family="Monospace")
        for k in range(0, self.HOURS + 1, 6):
            x = x0 + (x1 - x0) * k / self.HOURS
            text(cr, x, bt + 22, f"-{self.HOURS - k}h" if k < self.HOURS else "now", 6.5, DIM, align="center", family="Monospace")

        def X(t):
            return x0 + (x1 - x0) * (t - t0) / (now - t0)

        def Y(v):
            return y1 - (y1 - y0) * v / vmax

        keys = []
        for hh in pts:
            for k in hh["nodes"]:
                if k not in keys:
                    keys.append(k)
        for ki, key in enumerate(keys):
            series = [(hh["t"], hh["nodes"].get(key, {})) for hh in pts]
            series = [(t, v) for t, v in series if v.get("ok")]
            if len(series) < 2:
                continue
            # incoming: layered teal strands, like a ridge line
            for layer in range(7):
                off = layer * 2.2 + ki * 1.1
                rgb(cr, TEAL, 0.55 - layer * 0.07)
                cr.set_line_width(0.8)
                for j, (t, v) in enumerate(series):
                    yy = Y(v.get("in", 0)) + off
                    cr.line_to(X(t), yy) if j else cr.move_to(X(t), yy)
                cr.stroke()
            # outgoing: an orange line with points and a fall of dots under it
            rgb(cr, ORANGE)
            cr.set_line_width(1.3)
            for j, (t, v) in enumerate(series):
                cr.line_to(X(t), Y(v.get("out", 0))) if j else cr.move_to(X(t), Y(v.get("out", 0)))
            cr.stroke()
            step = max(1, len(series) // 90)
            for t, v in series[::step]:
                x, yy = X(t), Y(v.get("out", 0))
                rgb(cr, ORANGE)
                cr.arc(x, yy, 1.4, 0, 2 * math.pi)
                cr.fill()
                d = yy + 5
                while d < y1:
                    rgb(cr, ORANGE, 0.10 + 0.25 * (1 - (d - yy) / max(1, y1 - yy)))
                    cr.arc(x, d, 0.7, 0, 2 * math.pi)
                    cr.fill()
                    d += 6
        # bans: one tick per decision, stacked in hourly bins
        bins = {}
        for e in self.rep.get("events", []):
            if e.get("action") == "ban" and e["t"] >= t0:
                b = int((e["t"] - t0) // 3600)
                bins[b] = bins.get(b, 0) + 1
        rgb(cr, LINE)
        cr.move_to(x0, bt + 0.5)
        cr.line_to(x1, bt + 0.5)
        cr.stroke()
        bw = (x1 - x0) / self.HOURS
        for b, c in bins.items():
            for j in range(min(c, 6)):
                rgb(cr, ORANGE, 0.9 - j * 0.12)
                cr.rectangle(x0 + b * bw + 1, bt - 3 - j * 4, max(2, bw - 2), 2.5)
                cr.fill()
        if not pts:
            text(cr, (x0 + x1) / 2, (y0 + y1) / 2, "history builds up as passes run (one every 5 min)", 8, DIM, align="center")


class RuleDonut(Chart):
    def draw(self, cr, w, h):
        panel(cr, w, h, "active bans by rule")
        by = self.rep.get("active_by_rule", {})
        total = sum(by.values())
        r = min(w * 0.36, (h - 60) / 2)
        cx, cy = 22 + r, 34 + (h - 34) / 2
        cr.set_line_width(1)
        rgb(cr, LINE)
        cr.arc(cx, cy, r + 6, 0, 2 * math.pi)
        cr.stroke()
        a = -math.pi / 2
        items = sorted(by.items(), key=lambda kv: -kv[1])
        if total:
            for rule, n in items:
                da = 2 * math.pi * n / total
                rgb(cr, RULE_COLORS.get(rule, DIM))
                cr.set_line_width(r * 0.26)
                cr.arc(cx, cy, r * 0.8, a + 0.02, a + da - 0.02)
                cr.stroke()
                a += da
        else:
            rgb(cr, GRID)
            cr.set_line_width(r * 0.26)
            cr.arc(cx, cy, r * 0.8, 0, 2 * math.pi)
            cr.stroke()
        rgb(cr, BG)
        cr.arc(cx, cy, r * 0.62, 0, 2 * math.pi)
        cr.fill()
        text(cr, cx, cy - 6, total, max(14, r / 2.4), TEXT, align="center", valign="middle", weight="Light")
        text(cr, cx, cy + r * 0.28, "ACTIVE", 6.5, DIM, align="center", valign="middle", spacing=2)
        lx = cx + r + 26
        ly = 44
        for rule, n in items[:9]:
            rgb(cr, RULE_COLORS.get(rule, DIM))
            cr.rectangle(lx, ly + 3, 8, 8)
            cr.fill()
            text(cr, lx + 14, ly, rule.replace("_", " "), 7.5, TEXT)
            text(cr, w - 14, ly, n, 7.5, ORANGE, align="right", family="Monospace")
            rgb(cr, GRID)
            cr.set_line_width(1)
            cr.move_to(lx + 14, ly + 16.5)
            cr.line_to(w - 14, ly + 16.5)
            cr.stroke()
            ly += 21
        if not items:
            text(cr, lx, ly, "nothing banned", 8, DIM)


# ── tables ───────────────────────────────────────────────────────────────────

class Table(Gtk.Box):
    """A header and a list of rows of monospace cells, with optional buttons."""

    def __init__(self, columns):
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.columns = columns
        head = Gtk.Box(spacing=12)
        head.add_css_class("pg-head")
        for title, width, _ in columns:
            lab = Gtk.Label(label=title.upper(), xalign=0)
            lab.set_width_chars(width)
            lab.set_max_width_chars(width)
            if width >= 40:
                lab.set_hexpand(True)
            head.append(lab)
        self.append(head)
        self.listbox = Gtk.ListBox()
        self.listbox.add_css_class("pg-table")
        self.listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        sw = Gtk.ScrolledWindow()
        sw.set_vexpand(True)
        sw.set_child(self.listbox)
        self.append(sw)
        self.empty = Gtk.Label(label="")
        self.empty.add_css_class("pg-empty")

    def clear(self):
        if hasattr(self.listbox, "remove_all"):
            self.listbox.remove_all()
        else:
            child = self.listbox.get_first_child()
            while child:
                nxt = child.get_next_sibling()
                self.listbox.remove(child)
                child = nxt

    def add(self, cells, buttons=()):
        box = Gtk.Box(spacing=12)
        for (title, width, style), val in zip(self.columns, cells):
            lab = Gtk.Label(label=str(val), xalign=0)
            lab.set_width_chars(width)
            lab.set_max_width_chars(width)
            lab.set_ellipsize(Pango.EllipsizeMode.END)
            lab.set_tooltip_text(str(val))
            lab.add_css_class("pg-cell")
            if style:
                lab.add_css_class(style)
            if width >= 40:
                lab.set_hexpand(True)
            box.append(lab)
        for label, cb, style in buttons:
            b = Gtk.Button(label=label)
            b.add_css_class("pg-small")
            if style:
                b.add_css_class(style)
            b.connect("clicked", lambda _b, f=cb: f())
            box.append(b)
        self.listbox.append(box)

    def note(self, msg):
        lab = Gtk.Label(label=msg, xalign=0)
        lab.add_css_class("pg-cell")
        lab.add_css_class("dim")
        self.listbox.append(lab)


# ── the window ───────────────────────────────────────────────────────────────

class Dash(Gtk.ApplicationWindow):
    def __init__(self, app, report_path, tab=0):
        super().__init__(application=app, title="peer-guard")
        self.report_path = report_path
        self.rep = {}
        self.mtime = None
        self.set_default_size(1440, 960)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        root.add_css_class("pg-root")
        root.set_margin_top(12)
        root.set_margin_bottom(0)
        root.set_margin_start(14)
        root.set_margin_end(14)

        # header
        head = Gtk.Box(spacing=12)
        title = Gtk.Label(label="PEER·GUARD", xalign=0)
        title.add_css_class("pg-title")
        head.append(title)
        self.sub = Gtk.Label(label="", xalign=0)
        self.sub.add_css_class("pg-sub")
        self.sub.set_hexpand(True)
        self.sub.set_ellipsize(Pango.EllipsizeMode.END)
        head.append(self.sub)
        self.chip_mode = Gtk.Label()
        self.chip_fw = Gtk.Label()
        for c in (self.chip_mode, self.chip_fw):
            c.add_css_class("pg-chip")
            head.append(c)
        for label, cb in (("Run a pass now", self.on_run), ("Refresh", lambda *_: self.reload(force=True))):
            b = Gtk.Button(label=label)
            b.add_css_class("pg-btn")
            b.connect("clicked", cb)
            head.append(b)
        root.append(head)

        # charts
        self.bars = BansPerDay(230)
        self.gauges = Gauges(230, 560, hexpand=False)
        self.cards = NodeCards(230, 340, hexpand=False)
        row1 = Gtk.Box(spacing=10)
        for c in (self.bars, self.gauges, self.cards):
            row1.append(c)
        root.append(row1)
        self.waves = PeerWaves(270)
        self.donut = RuleDonut(270, 420, hexpand=False)
        row2 = Gtk.Box(spacing=10)
        row2.append(self.waves)
        row2.append(self.donut)
        root.append(row2)
        self.charts = (self.bars, self.gauges, self.cards, self.waves, self.donut)

        # tables
        self.nb = Gtk.Notebook()
        self.nb.set_vexpand(True)
        self.t_bans = Table([("address", 22, "orange"), ("node", 8, ""), ("rule", 12, ""), ("until (UTC)", 12, "dim"),
                             ("times", 5, ""), ("why", 48, "dim")])
        self.t_peers = Table([("node", 6, ""), ("dir", 4, ""), ("address", 30, ""), ("software", 34, "dim"),
                              ("connected", 9, ""), ("recv", 9, "teal"), ("sent", 9, "orange"), ("ping", 7, "dim")])
        self.t_events = Table([("when (UTC)", 12, "dim"), ("node", 8, ""), ("action", 8, "orange"), ("address", 22, ""),
                               ("rule", 12, ""), ("detail", 50, "dim")])
        self.t_fw = Table([("network", 24, "orange"), ("port", 8, ""), ("", 40, "dim")])
        self.t_allow = Table([("address", 30, "teal"), ("node", 8, ""), ("note", 50, "dim")])
        for t, name in ((self.t_bans, "ACTIVE BANS"), (self.t_peers, "PEERS"), (self.t_events, "DECISIONS"),
                        (self.t_fw, "FIREWALL"), (self.t_allow, "ALLOWED · GOOD PEERS")):
            self.nb.append_page(t, Gtk.Label(label=name))
        root.append(self.nb)

        # action bar
        bar = Gtk.Box(spacing=8)
        bar.add_css_class("pg-bar")
        self.entry = Gtk.Entry(placeholder_text="address or network, e.g. 1.2.3.4 or 1.2.3.0/24")
        self.entry.add_css_class("pg-entry")
        self.entry.set_width_chars(36)
        bar.append(self.entry)
        self.node_pick = Gtk.DropDown.new_from_strings(["all nodes"])
        bar.append(self.node_pick)
        bar.append(Gtk.Label(label="days"))
        self.days = Gtk.SpinButton.new_with_range(1, 365, 1)
        self.days.set_value(30)
        bar.append(self.days)
        for label, cb in (("Ban", self.on_ban_entry), ("Unban", self.on_unban_entry), ("Allow", self.on_allow_entry)):
            b = Gtk.Button(label=label)
            b.add_css_class("pg-btn")
            b.connect("clicked", cb)
            bar.append(b)
        self.msg = Gtk.Label(label="", xalign=0)
        self.msg.add_css_class("pg-msg")
        self.msg.set_hexpand(True)
        self.msg.set_ellipsize(Pango.EllipsizeMode.END)
        bar.append(self.msg)

        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        outer.append(root)
        root.set_vexpand(True)
        outer.append(bar)
        self.set_child(outer)
        self.node_keys = []
        self.reload(force=True)
        self.nb.set_current_page(tab)
        GLib.timeout_add_seconds(10, self.tick)

    # data
    def tick(self):
        self.reload()
        return True

    def reload(self, force=False):
        try:
            mt = os.stat(self.report_path).st_mtime
        except OSError as e:
            self.show_missing(str(e))
            return
        if not force and mt == self.mtime:
            self.update_header()
            return
        try:
            with open(self.report_path) as f:
                self.rep = json.load(f)
            self.mtime = mt
        except (OSError, ValueError) as e:
            self.show_missing(str(e))
            return
        for c in self.charts:
            c.update(self.rep)
        self.fill_tables()
        self.update_header()

    def show_missing(self, err):
        self.sub.set_text("no report yet: is peer-guard running? (systemctl status peer-guard.timer)")
        self.sub.set_tooltip_text(f"{self.report_path}: {err}")
        self.chip_mode.set_text("NO DATA")
        self.chip_fw.set_text("UFW ?")
        self.rep = {}
        for c in self.charts:
            c.update({})

    def update_header(self):
        rep = self.rep
        if not rep:
            return
        lp = rep.get("last_pass") or 0
        nxt = max(0, PASS_EVERY - (int(time.time()) - lp)) if lp else 0
        nodes = rep.get("nodes", [])
        up = sum(1 for n in nodes if n.get("ok"))
        self.sub.set_text(f"v{rep.get('version', '?')}  ·  last pass {ago(lp)} ago  ·  next in ~{max(1, nxt // 60)} min  ·  "
                          f"{up}/{len(nodes)} nodes answering  ·  {rep.get('bans_today', 0)} bans today")
        if rep.get("dry_run"):
            self.chip_mode.set_text("OBSERVE ONLY")
            self.chip_mode.remove_css_class("on")
            self.chip_mode.add_css_class("warn")
        else:
            self.chip_mode.set_text("ACTIVE")
            self.chip_mode.remove_css_class("warn")
            self.chip_mode.add_css_class("on")
        fw = rep.get("firewall", {})
        if fw.get("enabled"):
            self.chip_fw.set_text(f"UFW · {fw.get('scope', '').upper()} · {len(fw.get('rules', []))}")
            self.chip_fw.add_css_class("warn" if fw.get("error") else "on")
            self.chip_fw.set_tooltip_text(fw.get("error") or "whole-network bans are also firewall blocks"
                                          if fw.get("scope") == "networks" else "every ban is also a firewall block")
        else:
            self.chip_fw.set_text("UFW OFF")
            self.chip_fw.remove_css_class("on")
            self.chip_fw.set_tooltip_text("bans live in the nodes' own ban lists only")
        keys = [n["key"] for n in nodes]
        if keys != self.node_keys:
            self.node_keys = keys
            self.node_pick.set_model(Gtk.StringList.new(["all nodes"] + keys))

    def fill_tables(self):
        rep = self.rep
        t = self.t_bans
        t.clear()
        for b in rep.get("bans", []):
            t.add([b["addr"], b["node"], b["rule"], utc(b["until"], "%Y-%m-%d"), f"x{b.get('repeat', 1)}", b.get("reason", "")],
                  [("Unban", lambda b=b: self.confirm_cli(["unban", b["addr"], "--node", b["node"]],
                                                          f"Unban {b['addr']} on {b['node']}?", "Unban"), "teal")])
        if not rep.get("bans"):
            t.note("nothing banned right now")
        t = self.t_peers
        t.clear()
        for n in rep.get("nodes", []):
            for p in sorted(n.get("peers", []), key=lambda p: (p["dir"], -p["age"])):
                host = p["addr"].rsplit(":", 1)[0].strip("[]") if p["network"] in ("ipv4", "ipv6") else ""
                btns = []
                if host:
                    btns = [("Ban", lambda h=host, k=n["key"]: self.confirm_cli(
                                ["ban", h, "--node", k, "--days", "30", "--reason", "banned from the dashboard"],
                                f"Ban {h} on {k} for 30 days?", "Ban"), ""),
                            ("Allow", lambda h=host: self.confirm_cli(["allow", h], f"Never ban {h}?", "Allow"), "teal")]
                ping = f"{p['ping'] * 1000:.0f} ms" if isinstance(p.get("ping"), (int, float)) else "-"
                t.add([n["key"], p["dir"], p["addr"], p["agent"], ago(time.time() - p["age"]), kb(p["recv"]),
                       kb(p["sent"]), ping], btns)
        t = self.t_events
        t.clear()
        for e in reversed(rep.get("events", [])[-300:]):
            detail = e.get("reason", "")
            if e.get("days"):
                detail = f"{e['days']} d · {detail}"
            t.add([utc(e["t"]), e["node"], e["action"], e["addr"], e.get("rule", ""), detail])
        t = self.t_fw
        t.clear()
        fw = rep.get("firewall", {})
        if not fw.get("enabled"):
            t.note("the ufw part is off: bans live in the nodes' own ban lists. Re-run the installer with --ufw to add it.")
        elif fw.get("error"):
            t.note(f"ufw: {fw['error']}")
        for net, port in fw.get("rules", []):
            t.add([net, port, "deny tcp, top rule, tagged peer-guard"])
        if fw.get("enabled") and not fw.get("rules") and not fw.get("error"):
            t.note("no blocks right now" + (" (only whole-network bans become blocks)" if fw.get("scope") == "networks" else ""))
        t = self.t_allow
        t.clear()
        for a in rep.get("allow", []):
            t.add([a, "all", "never banned by a rule"],
                  [("Remove", lambda a=a: self.confirm_cli(["disallow", a], f"Take {a} off the allow list?", "Remove"), "")])
        for addr, node, v in rep.get("good", [])[:100]:
            t.add([addr, node, f"delivered blocks · {v.get('agent', '')} · last seen {ago(v.get('last', 0))} ago"])

    # actions
    def target(self):
        a = self.entry.get_text().strip()
        if not a:
            self.say("type an address or network first", err=True)
            return None
        return a

    def picked_node(self):
        i = self.node_pick.get_selected()
        return "all" if i in (0, Gtk.INVALID_LIST_POSITION) or i > len(self.node_keys) else self.node_keys[i - 1]

    def on_ban_entry(self, *_):
        a = self.target()
        if a:
            d = int(self.days.get_value())
            n = self.picked_node()
            self.confirm_cli(["ban", a, "--node", n, "--days", str(d), "--reason", "banned from the dashboard"],
                             f"Ban {a} on {n} for {d} days?", "Ban")

    def on_unban_entry(self, *_):
        a = self.target()
        if a:
            n = self.picked_node()
            self.confirm_cli(["unban", a, "--node", n], f"Unban {a} on {n}?", "Unban")

    def on_allow_entry(self, *_):
        a = self.target()
        if a:
            self.confirm_cli(["allow", a], f"Never ban {a}? Bans covering it are lifted.", "Allow")

    def on_run(self, *_):
        self.run_cli(["run"])

    def confirm_cli(self, args, question, verb):
        dlg = Gtk.AlertDialog()
        dlg.set_message(question)
        dlg.set_detail("Runs: peer-guard " + " ".join(args) + "\nYour password is asked next.")
        dlg.set_buttons(["Cancel", verb])
        dlg.set_cancel_button(0)
        dlg.set_default_button(1)

        def done(d, res):
            try:
                if d.choose_finish(res) == 1:
                    self.run_cli(args)
            except GLib.Error:
                pass
        dlg.choose(self, None, done)

    def run_cli(self, args):
        if os.geteuid() == 0:
            argv = [CLI, *args]
        elif shutil.which("pkexec"):
            argv = ["pkexec", CLI, *args]
        else:
            self.say(f"no pkexec here; in a terminal run: sudo peer-guard {' '.join(args)}", err=True)
            return
        self.say("running: peer-guard " + " ".join(args) + " ...")
        try:
            proc = Gio.Subprocess.new(argv, Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_MERGE)
        except GLib.Error as e:
            self.say(str(e), err=True)
            return

        def done(p, res):
            try:
                _, out, _ = p.communicate_utf8_finish(res)
            except GLib.Error as e:
                self.say(str(e), err=True)
                return
            lines = [l for l in (out or "").strip().splitlines() if l.strip()]
            rc = p.get_exit_status()
            if rc in (126, 127) and not lines:
                self.say("cancelled", err=True)
            else:
                self.say(lines[-1] if lines else ("done" if rc == 0 else f"failed ({rc})"), err=rc != 0)
                if len(lines) > 1:
                    self.msg.set_tooltip_text("\n".join(lines[-30:]))
            self.reload(force=True)
        proc.communicate_utf8_async(None, None, done)

    def say(self, msg, err=False):
        self.msg.set_text(msg)
        if err:
            self.msg.add_css_class("err")
        else:
            self.msg.remove_css_class("err")


class App(Gtk.Application):
    def __init__(self, report, tab=0):
        super().__init__(application_id="io.github.peerguard.Dashboard", flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.report = report
        self.tab = tab

    def do_activate(self):
        settings = Gtk.Settings.get_default()
        if settings:
            settings.set_property("gtk-application-prefer-dark-theme", True)
        prov = Gtk.CssProvider()
        if hasattr(prov, "load_from_string"):
            prov.load_from_string(CSS)
        else:
            prov.load_from_data(CSS.encode(), -1)
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), prov, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        Dash(self, self.report, self.tab).present()


def main():
    report = REPORT
    args = sys.argv[1:]
    if args and args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    tab = 0
    while len(args) >= 2 and args[0] in ("--report", "--tab"):
        if args[0] == "--report":
            report = args[1]
        else:
            tab = int(args[1])
        args = args[2:]
    if args and args[0] == "--version":
        print(f"peer-guard-dash {VERSION}")
        return 0
    return App(report, tab).run([sys.argv[0]])


if __name__ == "__main__":
    sys.exit(main())
