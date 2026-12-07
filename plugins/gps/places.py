"""Offline "where is this?" lookup: the nearest town in a bundled GeoNames extract (see NOTICE.txt).
Nothing is sent to anyone: a position is turned into "City, Region, Country" using local data only.
The table is read on first use (about 145,000 places, a few tens of MB of memory) and kept for the life of the server."""
import bisect
import csv
import gzip
import json
import math
import sys
import threading
from array import array
from pathlib import Path

_DIR = Path(__file__).parent
_lock = threading.Lock()
_data = None
_cache: dict = {}
MAX_KM = 100.0  # farther than this from any town: only the country is shown


def _load():
    global _data
    with _lock:
        if _data:
            return _data
        rows = []
        with gzip.open(_DIR / "places.csv.gz", "rt", encoding="utf-8", newline="") as f:
            for lat, lon, name, adm, cc in csv.reader(f):
                rows.append((float(lat), float(lon), name, sys.intern(adm), sys.intern(cc)))
        rows.sort()
        countries = json.loads((_DIR / "countries.json").read_text("utf-8"))
        _data = (array("f", [r[0] for r in rows]), array("f", [r[1] for r in rows]), [r[2] for r in rows],
                 [r[3] for r in rows], [r[4] for r in rows], countries)
        return _data


def _km(lat1, lon1, lat2, lon2) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 6371.0 * 2 * math.asin(min(1.0, math.sqrt(a)))


def lookup(lat: float, lon: float) -> dict | None:
    """{"city","region","country","text"} for the nearest place, or None when nothing is known."""
    key = (round(lat, 2), round(lon, 2))
    if key in _cache:
        return _cache[key]
    lats, lons, names, adms, ccs, countries = _load()
    best, bd = None, 1e9
    for span in (0.5, 2.0, 8.0):
        lo, hi = bisect.bisect_left(lats, lat - span), bisect.bisect_right(lats, lat + span)
        wide = span / max(0.05, math.cos(math.radians(lat)))
        for i in range(lo, hi):
            if abs(lons[i] - lon) > wide and abs(abs(lons[i] - lon) - 360) > wide:
                continue
            d = _km(lat, lon, lats[i], lons[i])
            if d < bd:
                best, bd = i, d
        if best is not None and bd < span * 80:
            break
    out = None
    if best is not None:
        country = countries.get(ccs[best], ccs[best])
        if bd <= MAX_KM:
            city, region = names[best], adms[best]
            parts = [city] + ([region] if region and region != city else []) + [country]
            out = {"city": city, "region": region, "country": country, "text": ", ".join(parts)}
        elif bd <= 250:
            out = {"city": "", "region": "", "country": country, "text": country}
    if len(_cache) > 2000:
        _cache.clear()
    _cache[key] = out
    return out
