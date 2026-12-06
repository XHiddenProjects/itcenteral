#!/usr/bin/env python3
"""Fail if any theme token pair in frontend/app.css drops below WCAG AA (4.5:1 text, 3:1 for the focus ring/borders we rely on)."""
import re, sys, pathlib
css = (pathlib.Path(__file__).resolve().parent.parent / "frontend" / "app.css").read_text()
themes = {}
for m in re.finditer(r"(?::root,)?\[data-theme=([\w-]+)\]\{(.*?)\n\}", css, re.S):
    themes[m.group(1)] = dict(re.findall(r"--([\w-]+):(#[0-9a-fA-F]{3,6})", m.group(2)))
for f in sorted((pathlib.Path(__file__).resolve().parent.parent / "plugins").glob("*/*.css")):  # themes shipped as plugins
    for m in re.finditer(r"\[data-theme=([\w-]+)\]\{([^}]*)\}", f.read_text()):
        themes[m.group(1)] = dict(re.findall(r"--([\w-]+):(#[0-9a-fA-F]{3,6})", m.group(2)))
def lum(h):
    h = h.lstrip("#"); h = "".join(c * 2 for c in h) if len(h) == 3 else h
    c = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    c = [v / 12.92 if v <= .03928 else ((v + .055) / 1.055) ** 2.4 for v in c]
    return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]
def ratio(a, b):
    x, y = sorted((lum(a), lum(b)), reverse=True); return (x + .05) / (y + .05)
TEXT = [("text", "bg"), ("text", "panel"), ("text", "panel2"), ("muted", "bg"), ("muted", "panel"), ("muted", "panel2"), ("muted", "gray-bg"), ("brand", "panel"), ("brand", "bg"),
        ("on-brand", "brand"), ("on-brand", "brand-d"), ("crit", "crit-bg"), ("high", "high-bg"), ("med", "med-bg"), ("low", "low-bg"), ("ok", "ok-bg"), ("crit", "panel"),
        ("side-text", "side"), ("side-muted", "side"), ("side-text", "side2"), ("kev-text", "kev-bg"), ("code-text", "code-bg")] + [(f"tk-{k}", "code-bg") for k in ("c", "s", "n", "k", "l", "f", "a", "v", "add", "del")]
UI = [("border-strong", "panel"), ("focus", "panel"), ("focus", "bg")]
bad = 0
for name, t in themes.items():
    if "text" not in t: continue
    for fg, bg in TEXT:
        if fg in t and bg in t:
            r = ratio(t[fg], t[bg])
            if r < 4.5: print(f"FAIL {name}: {fg} on {bg} = {r:.2f}"); bad += 1
    for fg, bg in UI:
        if fg in t and bg in t and ratio(t[fg], t[bg]) < 3: print(f"FAIL {name}: {fg} vs {bg} = {ratio(t[fg], t[bg]):.2f} (<3)"); bad += 1
print(f"{len(themes)} themes checked, {bad} problem(s)")
sys.exit(1 if bad else 0)
