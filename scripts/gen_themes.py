#!/usr/bin/env python3
"""Generate plugins/theme-swapper (15 theme families x light/dark) with WCAG AA contrast guaranteed by construction.

Run:  python scripts/gen_themes.py        (then python scripts/check_contrast.py)
Each family is a hue plus a few knobs; every text/background pair is nudged until it reaches the required ratio.
"""
import colorsys, json, pathlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "plugins" / "theme-swapper"

# id, name, background hue, tint strength (0-1), brand hue, brand saturation
FAMILIES = [
    ("ocean", "Ocean", 195, 1.0, 195, .80), ("forest", "Forest", 140, .8, 145, .55), ("sunset", "Sunset", 18, 1.0, 14, .85),
    ("lavender", "Lavender", 265, 1.0, 262, .65), ("rose", "Rose", 340, 1.0, 336, .70), ("slate", "Slate", 215, .35, 215, .45),
    ("mint", "Mint", 160, .9, 163, .70), ("amber", "Amber", 40, 1.0, 36, .90), ("nord", "Nord", 218, .55, 193, .55),
    ("solarized", "Solarized", 46, .9, 175, .75), ("coffee", "Coffee", 28, .6, 24, .55), ("cherry", "Cherry", 350, .8, 350, .75),
    ("graphite", "Graphite", 220, .12, 205, .55), ("teal", "Teal", 178, 1.0, 177, .85), ("indigo", "Indigo", 235, 1.0, 232, .70),
]


def hsl(h, s, l):
    r, g, b = colorsys.hls_to_rgb((h % 360) / 360, max(0, min(1, l)), max(0, min(1, s)))
    return "#%02x%02x%02x" % (round(r * 255), round(g * 255), round(b * 255))


def lum(hx):
    c = [int(hx[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [v / 12.92 if v <= .03928 else ((v + .055) / 1.055) ** 2.4 for v in c]
    return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]


def ratio(a, b):
    x, y = sorted((lum(a), lum(b)), reverse=True)
    return (x + .05) / (y + .05)


def fit(h, s, l, against, need, step):
    """Move lightness in `step` direction until the colour reaches `need`:1 against every colour in `against`."""
    for _ in range(200):
        c = hsl(h, s, l)
        if all(ratio(c, a) >= need for a in against):
            return c
        l += step
    return c


STATUS_LIGHT = "--crit:#b42318;--crit-bg:#fde7e5;--high:#b4400a;--high-bg:#ffead6;--med:#8a5300;--med-bg:#fdf0c9;--low:#175cd3;--low-bg:#dbeafe;--ok:#067647;--ok-bg:#d6f5e1;--kev-bg:#7a271a;--kev-text:#fff;"
STATUS_DARK = "--crit:#ffa8a0;--crit-bg:#51201d;--high:#ffbd8a;--high-bg:#4d2a10;--med:#f7d070;--med-bg:#47360c;--low:#9cc9ff;--low-bg:#173a69;--ok:#7aebab;--ok-bg:#14412c;--kev-bg:#a4301f;--kev-text:#fff;"
LIGHT_SHADOW = "--shadow:0 1px 2px rgba(16,24,40,.06),0 2px 6px rgba(16,24,40,.06);--shadow-lg:0 24px 60px rgba(9,15,28,.35);"
DARK_SHADOW = "--shadow:0 1px 2px rgba(0,0,0,.4);--shadow-lg:0 24px 60px rgba(0,0,0,.6);"


def light(fid, h, t, bh, bs):
    bg, panel, panel2 = hsl(h, .30 * t, .96), "#ffffff", hsl(h, .30 * t, .975)
    border, gray = hsl(h, .22 * t, .86), hsl(h, .26 * t, .92)
    text = hsl(h, .35 * t + .05, .12)
    muted = fit(h, .14 * t + .04, .40, [bg, panel, panel2, gray], 4.6, -.01)
    bstrong = fit(h, .14 * t + .04, .60, [panel, bg], 3.2, -.01)
    brand = fit(bh, bs, .52, [panel, bg, panel2, gray], 4.8, -.01)
    brand_d = fit(bh, bs, .38, [panel], 6, -.01)
    side, side2 = hsl(h, .45 * t + .05, .12), hsl(h, .40 * t + .05, .19)
    side_text = fit(h, .25 * t + .05, .80, [side, side2], 7, .01)
    side_muted = fit(h, .18 * t + .05, .62, [side, side2], 4.8, .01)
    code_bg = hsl(h, .40 * t + .05, .09)
    c = [brand, hsl(bh + 150, .70, .36), "#c4750a", "#7c3aed", "#d92d6a", "#5b6b84"]
    return (f"[data-theme={fid}-light]{{color-scheme:light;--bg:{bg};--panel:{panel};--panel2:{panel2};--border:{border};--border-strong:{bstrong};--text:{text};--muted:{muted};"
            f"--brand:{brand};--brand-d:{brand_d};--on-brand:#fff;--side:{side};--side2:{side2};--side-text:{side_text};--side-muted:{side_muted};--side-active:#fff;"
            f"{STATUS_LIGHT}--gray-bg:{gray};--code-bg:{code_bg};--code-text:{hsl(h, .4, .90)};--focus:{brand};{LIGHT_SHADOW}"
            f"--c1:{c[0]};--c2:{c[1]};--c3:{c[2]};--c4:{c[3]};--c5:{c[4]};--c6:{c[5]};}}")


def dark(fid, h, t, bh, bs):
    bg, panel, panel2 = hsl(h, .40 * t + .03, .08), hsl(h, .35 * t + .03, .12), hsl(h, .32 * t + .03, .155)
    border, gray = hsl(h, .28 * t + .03, .24), hsl(h, .30 * t + .03, .19)
    text = hsl(h, .40 * t + .05, .94)
    muted = fit(h, .18 * t + .04, .66, [bg, panel, panel2, gray], 4.8, .01)
    bstrong = fit(h, .20 * t + .04, .46, [panel, bg], 3.2, .01)
    brand = fit(bh, bs, .60, [panel, bg, panel2, gray], 5.2, .01)
    on_brand = fit(bh, .5, .10, [brand], 5, -.005)
    brand_d = fit(bh, bs, .52, [panel], 4.6, .01)
    side, side2 = hsl(h, .45 * t + .03, .055), hsl(h, .35 * t + .03, .14)
    side_text = fit(h, .25 * t + .05, .82, [side, side2], 7, .01)
    side_muted = fit(h, .18 * t + .05, .64, [side, side2], 4.8, .01)
    code_bg = hsl(h, .40 * t + .03, .05)
    c = [brand, hsl(bh + 150, .65, .65), "#f0b250", "#b794f6", "#f58bb0", "#9fb0cc"]
    return (f"[data-theme={fid}-dark]{{color-scheme:dark;--bg:{bg};--panel:{panel};--panel2:{panel2};--border:{border};--border-strong:{bstrong};--text:{text};--muted:{muted};"
            f"--brand:{brand};--brand-d:{brand_d};--on-brand:{on_brand};--side:{side};--side2:{side2};--side-text:{side_text};--side-muted:{side_muted};--side-active:#fff;"
            f"{STATUS_DARK}--gray-bg:{gray};--code-bg:{code_bg};--code-text:{hsl(h, .4, .92)};--focus:{fit(bh, bs, .70, [panel, bg], 4.6, .01)};{DARK_SHADOW}"
            f"--c1:{c[0]};--c2:{c[1]};--c3:{c[2]};--c4:{c[3]};--c5:{c[4]};--c6:{c[5]};}}")


def main():
    css = ["/* GENERATED by scripts/gen_themes.py: 15 theme families, each with a light and a dark variant (WCAG AA contrast checked). */"]
    themes = []
    for fid, name, h, t, bh, bs in FAMILIES:
        css += [light(fid, h, t, bh, bs), dark(fid, h, t, bh, bs)]
        themes += [{"id": f"{fid}-light", "name": name, "family": fid, "mode": "light", "dark": False, "css": "themes.css"},
                   {"id": f"{fid}-dark", "name": name, "family": fid, "mode": "dark", "dark": True, "css": "themes.css"}]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "themes.css").write_text("\n".join(css) + "\n")
    (OUT / "plugin.json").write_text(json.dumps({
        "id": "theme-swapper", "name": "Theme swapper", "version": "1.0.0",
        "description": "Fifteen colour themes, each with a light and a dark version. Pick one in your account settings; the light/dark button in the header switches between its two versions.",
        "author": "ITCenteral", "themes": themes}, indent=2) + "\n")
    print(f"wrote {len(themes)} themes")


if __name__ == "__main__":
    main()
