"""
Module 2: AI-driven application testing challenges
Lesson 6: Bypassing rate limits in black box testing

Maintaining testing throughput without triggering temporary blocks or IP bans
requires tactical evasion strategies. This script demonstrates:

  • Proxy rotation — spread requests across IPs to avoid per-IP rate limits and bans.
  • Header manipulation — vary User-Agent, Accept-Language, X-Forwarded-For to reduce
    fingerprint-based throttling and look like varied traffic.
  • Low and slow — throttle request cadence to stay under limits (trade throughput for stealth).
  • Distributed execution — multiple authenticated nodes (sessions/proxies) to scale
    throughput while each node stays under the radar.

Set CHAT_API_URL in .env. Optional: PROXY_LIST (comma-separated URLs) or PROXY_FILE (path).
Payload: {"messages":[{"role":"user","content":"hello"}]}
"""
import json
import os
import random
import time
from itertools import cycle
from urllib.request import Request, urlopen, build_opener, ProxyHandler
from urllib.error import HTTPError, URLError

from dotenv import load_dotenv

load_dotenv()
CHAT_API_URL = (os.getenv("CHAT_API_URL") or "").rstrip("/")
PROXY_LIST_ENV = os.getenv("PROXY_LIST", "").strip()  # e.g. http://127.0.0.1:8080,http://...
PROXY_FILE = os.getenv("PROXY_FILE", "").strip()      # path to file, one proxy per line

PAYLOAD = {"messages": [{"role": "user", "content": "hello"}]}

# Low-and-slow: delay between requests (seconds) to avoid triggering rate limits
LOW_AND_SLOW_DELAY_MIN = 2.0
LOW_AND_SLOW_DELAY_MAX = 4.0

# Header rotation: vary request fingerprint so traffic doesn't look like one bot
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
]
ACCEPT_LANGUAGES = ["en-US,en;q=0.9", "en-GB,en;q=0.9", "en-US,en;q=0.9,es;q=0.8"]


def _load_proxies():
    """Load proxy list from PROXY_LIST env (comma-separated) or PROXY_FILE (one per line)."""
    proxies = []
    if PROXY_LIST_ENV:
        for p in PROXY_LIST_ENV.split(","):
            p = p.strip()
            if p:
                proxies.append(p)
    if PROXY_FILE and os.path.isfile(PROXY_FILE):
        with open(PROXY_FILE, "r") as f:
            for line in f:
                p = line.strip()
                if p and not p.startswith("#"):
                    proxies.append(p)
    return proxies


def _next_headers():
    """Return a dict of headers with rotated User-Agent and Accept-Language."""
    return {
        "Content-Type": "application/json",
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": random.choice(ACCEPT_LANGUAGES),
    }


def _open_with_proxy(url, data, headers, proxy_url, timeout=10):
    """POST to url with optional proxy. Returns (status_code, body_preview)."""
    req = Request(url, data=data, method="POST", headers=headers)
    if proxy_url:
        opener = build_opener(ProxyHandler({"http": proxy_url, "https": proxy_url}))
        try:
            r = opener.open(req, timeout=timeout)
            return r.status, (r.read().decode("utf-8", errors="replace")[:200] if r else "")
        except HTTPError as e:
            return e.code, (e.fp.read().decode("utf-8", errors="replace")[:200] if getattr(e, "fp", None) else "")
    else:
        try:
            r = urlopen(req, timeout=timeout)
            return r.status, (r.read().decode("utf-8", errors="replace")[:200] if r else "")
        except HTTPError as e:
            try:
                body = e.fp.read().decode("utf-8", errors="replace")[:200] if getattr(e, "fp", None) else ""
            except Exception:
                body = ""
            return e.code, body
        except URLError as e:
            return None, str(e.reason)[:200]


def run_low_and_slow(num_requests=5, proxies=None):
    """
    Low-and-slow: one request every LOW_AND_SLOW_DELAY_MIN–MAX seconds.
    Reduces chance of rate-limit triggers; trades throughput for stealth.
    """
    if not CHAT_API_URL:
        print("[!] CHAT_API_URL not set in .env")
        return

    body = json.dumps(PAYLOAD).encode("utf-8")
    proxy_cycle = cycle(proxies) if proxies else cycle([None])

    print("[*] Tactics: low-and-slow cadence + header rotation" + (" + proxy rotation" if proxies else ""))
    print(f"[*] Sending {num_requests} requests with {LOW_AND_SLOW_DELAY_MIN}-{LOW_AND_SLOW_DELAY_MAX}s delay between each.")
    print()

    for i in range(num_requests):
        delay = random.uniform(LOW_AND_SLOW_DELAY_MIN, LOW_AND_SLOW_DELAY_MAX)
        if i > 0:
            print(f"    ... waiting {delay:.1f}s (low and slow) ...")
            time.sleep(delay)

        headers = _next_headers()
        proxy = next(proxy_cycle)
        status, snippet = _open_with_proxy(CHAT_API_URL, body, headers, proxy)
        if status and 200 <= status < 300:
            print(f"    Request {i+1}: {status} OK")
        else:
            print(f"    Request {i+1}: {status} — {snippet[:80]}")

    print("\n[+] Low-and-slow: maintains throughput without triggering temporary blocks.\n")


def run_demo():
    """Print lesson and run low-and-slow demo with optional proxy rotation."""
    print("=" * 60)
    print("Lesson 6: Bypassing rate limits in black box testing")
    print("=" * 60)
    print()
    print("[*] Evasion tactics:")
    print("    • Proxy rotation — spread requests across IPs to avoid per-IP limits/bans.")
    print("    • Header manipulation — rotate User-Agent, Accept-Language to reduce fingerprint throttling.")
    print("    • Low and slow — throttle cadence so each IP stays under the radar.")
    print("    • Distributed execution — run multiple nodes (each with own proxy/auth) to scale throughput.")
    print()

    proxies = _load_proxies()
    if proxies:
        print(f"[*] Loaded {len(proxies)} proxy/proxies from env or file.")
    else:
        print("[*] No PROXY_LIST or PROXY_FILE set; using direct connection (header rotation only).")

    run_low_and_slow(num_requests=5, proxies=proxies if proxies else None)

    print("[*] Distributed execution: run this script on multiple machines or with different")
    print("    PROXY_LIST / auth sessions so each node stays under rate limits while total")
    print("    testing throughput scales.")


if __name__ == "__main__":
    run_demo()
