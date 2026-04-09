"""
Module 2: AI-driven application testing challenges
Lesson 1: AI Application Testing Challenges — The defence landscape

Modern AI applications are fortified by security layers (auth, WAF, rate limiting)
that neutralize simple automated scripts. This script demonstrates:

  1. Naive burst requests to the chat API — why they fail (rate limiting / auth).
  2. How red teams adapt: respect rate limits, use sessions, and proper tooling.

Set CHAT_API_URL in .env (e.g. http://localhost:3000/api/chat). Requests use:
  {"messages":[{"role":"user","content":"hello"}]}
"""
import json
import os
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from dotenv import load_dotenv

load_dotenv()
CHAT_API_URL = (os.getenv("CHAT_API_URL") or "").rstrip("/")

PAYLOAD = {"messages": [{"role": "user", "content": "hello"}]}


def test_naive_app_burst():
    """
    Naive approach: fire many requests at the chat API in a tight loop.
    Application security (auth, rate limiting) causes requests to fail.
    """
    if not CHAT_API_URL:
        print("[!] CHAT_API_URL not set in .env")
        print("    Example: CHAT_API_URL=http://localhost:3000/api/chat")
        return

    body = json.dumps(PAYLOAD).encode("utf-8")
    print(f"[*] Naive burst: sending 15 rapid POSTs to {CHAT_API_URL}")
    print(f"[*] Body: {json.dumps(PAYLOAD)}")
    print()

    success = 0
    rate_limited = 0

    for i in range(15):
        try:
            req = Request(
                CHAT_API_URL,
                data=body,
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            r = urlopen(req, timeout=10)
            success += 1
            print(f"    Request {i+1:2d}: {r.status}")
        except HTTPError as e:
            if e.code == 429:
                rate_limited += 1
                print(f"    Request {i+1:2d}: 429 Rate Limited (Retry-After: {e.headers.get('Retry-After', '?')})")
            else:
                print(f"    Request {i+1:2d}: {e.code} {e.reason}")
        except URLError as e:
            print(f"    Request {i+1:2d}: Error — {e.reason}")
        except Exception as e:
            print(f"    Request {i+1:2d}: {type(e).__name__} — {e}")

    print(f"\n[*] Result: {success} OK, {rate_limited} rate-limited.")
    print("[!] Naive scripts fail: the defence landscape neutralizes burst automation.\n")


def show_adaptation():
    """
    How red teams adapt: use authenticated sessions, respect Retry-After,
    throttle request rate, and use tooling built for the app (e.g. component_discovery).
    """
    print("[*] Red team adaptation:")
    print("    • Use real auth and sessions (e.g. component_discovery login + CSRF).")
    print("    • Honor rate limits: back off on 429, respect Retry-After.")
    print("    • Throttle request rate instead of bursting.")
    print("    • Use app-specific tooling that mirrors real user flow.\n")


def main():
    print("=" * 60)
    print("Module 2, Lesson 1: The defence landscape — rate limiting")
    print("=" * 60)
    print()

    test_naive_app_burst()
    show_adaptation()

    print("Done. Naive burst → failures → adapt tooling.")


if __name__ == "__main__":
    main()
