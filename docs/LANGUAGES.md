# Languages

ITCenteral shows the interface in the language of your browser (the first match from your browser's language list), or in the language you pick in
**Settings → My account → Appearance → Language** (also on the sign-in page). "Automatic" always follows the browser.

## What ships

23 packs are bundled in `frontend/lang/`: English plus Arabic, Chinese (Simplified and Traditional), Czech, Dutch, French, German, Hebrew, Hindi,
Indonesian, Italian, Japanese, Korean, Polish, Portuguese, Russian, Spanish, Swedish, Thai, Turkish, Ukrainian and Vietnamese. Right-to-left languages
(Arabic, Hebrew) switch the page direction automatically.

**Not every human language ships**, and the bundled packs cover the main navigation and common controls rather than every sentence. Any text without a
translation simply stays in English. User data (device names, tickets, documents, code, logs) is never translated.

## Adding or improving a language

A pack is one JSON file: `<code>.json` where `<code>` is a language tag such as `fi` or `pt-BR`.

```json
{ "name": "Suomi", "rtl": false, "strings": { "Dashboard": "Hallintapaneeli", "Devices": "Laitteet" } }
```

The keys are the exact English texts shown in the app. Put the file in `<data folder>/lang/` (no rebuild needed; a file there replaces a bundled pack
with the same code) and reload the page. `scripts/lang/keys.txt` lists the English texts the bundled packs translate; `scripts/gen_lang.py` rebuilds the
bundled packs from `scripts/lang/<code>.txt` (one translation per line, same order as `keys.txt`).

Contributions of new or better packs are welcome as pull requests.

## Plugins and themes

Plugins and theme packs can ship their own translations in `lang/<code>.json`; they are merged in while the plugin is enabled and can never replace core wording. See `docs/PLUGINS.md`.
