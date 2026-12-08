"""VirusTotal v3 URL lookup. Reads the report first (fast, free, nothing is submitted);
only submits the URL for scanning if VirusTotal has never seen it."""
import base64
import os
import time
from pathlib import Path

import requests

API = "https://www.virustotal.com/api/v3"
_cache = {}  # url -> (expires_at, result)
TTL = 3600


def load_key(env_file=None):
    """API key from the VIRUSTOTAL_API_KEY environment variable or the .env file (never logged)."""
    key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    path = Path(env_file or Path(__file__).resolve().parent.parent / ".env")
    if not key and path.exists():
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            name, _, val = line.partition("=")
            if name.strip() == "VIRUSTOTAL_API_KEY":
                key = val.strip().strip("\"'")
    return key


def url_id(url):
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def _unavailable(reason):
    return {"available": False, "reason": reason, "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0}


def lookup(url, key, http=requests, wait=14):
    if not key:
        return _unavailable("No VirusTotal API key configured (add it to .env).")
    hit = _cache.get(url)
    if hit and hit[0] > time.time():
        return hit[1]
    h = {"x-apikey": key, "accept": "application/json"}
    uid = url_id(url)
    try:
        r = http.get(f"{API}/urls/{uid}", headers=h, timeout=15)
        if r.status_code == 404:  # never scanned before -> submit and poll
            s = http.post(f"{API}/urls", headers=h, data={"url": url}, timeout=15)
            if s.status_code not in (200, 201):
                return _unavailable(f"VirusTotal rejected the submission (HTTP {s.status_code}).")
            aid, stats, end = s.json()["data"]["id"], None, time.time() + wait
            while time.time() < end:
                time.sleep(2)
                a = http.get(f"{API}/analyses/{aid}", headers=h, timeout=15)
                if a.status_code == 200 and a.json()["data"]["attributes"]["status"] == "completed":
                    stats = a.json()["data"]["attributes"]["stats"]
                    break
            if stats is None:
                return _unavailable("VirusTotal scan still running; try again in a minute.")
        elif r.status_code == 200:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        elif r.status_code in (401, 403):
            return _unavailable("VirusTotal rejected the API key.")
        elif r.status_code == 429:
            return _unavailable("VirusTotal rate limit reached (free keys: 4 requests/minute).")
        else:
            return _unavailable(f"VirusTotal error (HTTP {r.status_code}).")
        out = {"available": True, "reason": "", "permalink": f"https://www.virustotal.com/gui/url/{uid}",
               **{k: int(stats.get(k, 0) or 0) for k in ("malicious", "suspicious", "harmless", "undetected")}}
        _cache[url] = (time.time() + TTL, out)
        return out
    except requests.Timeout:
        return _unavailable("VirusTotal timed out.")
    except (requests.RequestException, KeyError, ValueError, TypeError):
        return _unavailable("Could not reach VirusTotal or got an unexpected response.")
