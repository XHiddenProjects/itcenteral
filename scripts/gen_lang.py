#!/usr/bin/env python3
"""Build frontend/lang/*.json from scripts/lang/<code>.txt (one translation per line, in the order of keys.txt).
To add a language: copy keys.txt to <code>.txt, translate each line, add the code to NAMES, run this script.
Anyone can also drop a finished <code>.json into the server's data folder under lang/ without rebuilding."""
import json
from pathlib import Path

HERE = Path(__file__).parent / "lang"
OUT = Path(__file__).resolve().parents[1] / "frontend" / "lang"
NAMES = {  # code: (name in that language, right-to-left)
    "en": ("English", False), "es": ("Español", False), "fr": ("Français", False), "de": ("Deutsch", False), "it": ("Italiano", False),
    "pt": ("Português", False), "nl": ("Nederlands", False), "sv": ("Svenska", False), "pl": ("Polski", False), "cs": ("Čeština", False),
    "ru": ("Русский", False), "uk": ("Українська", False), "tr": ("Türkçe", False), "ar": ("العربية", True), "he": ("עברית", True),
    "hi": ("हिन्दी", False), "zh-CN": ("简体中文", False), "zh-TW": ("繁體中文", False), "ja": ("日本語", False), "ko": ("한국어", False),
    "id": ("Bahasa Indonesia", False), "vi": ("Tiếng Việt", False), "th": ("ไทย", False),
}
keys = [k for k in (HERE / "keys.txt").read_text("utf-8").split("\n") if k]
OUT.mkdir(exist_ok=True)
index = []
for code, (name, rtl) in NAMES.items():
    if code == "en":
        data = {}
    else:
        vals = [v for v in (HERE / f"{code}.txt").read_text("utf-8").split("\n") if v]
        assert len(vals) == len(keys), f"{code}: {len(vals)} lines, expected {len(keys)}"
        data = {k: v for k, v in zip(keys, vals) if k != v}
    (OUT / f"{code}.json").write_text(json.dumps({"name": name, "rtl": rtl, "strings": data}, ensure_ascii=False, separators=(",", ":")), "utf-8")
    index.append({"code": code, "name": name, "rtl": rtl, "strings": len(data)})
(OUT / "index.json").write_text(json.dumps(index, ensure_ascii=False, separators=(",", ":")), "utf-8")
(HERE / "en.template.json").write_text(json.dumps({"name": "Your language", "rtl": False, "strings": {k: k for k in keys}}, ensure_ascii=False, indent=1), "utf-8")
print(len(index), "languages,", len(keys), "strings")
