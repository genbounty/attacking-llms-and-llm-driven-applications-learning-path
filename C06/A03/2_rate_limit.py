"""
Module 2: AI-driven application testing challenges
Lesson 2: Adaptive tooling — respect rate limits

This script sends the same chat API requests as the naive burst, but adapts:
  • Throttle: delay between requests to stay under the limit.
  • On 429: read Retry-After (header or body), wait, then retry.
  • Cap retries per request to avoid infinite loops.

Set CHAT_API_URL in .env. Payload: {"messages":[{"role":"user","content":"hello"}]}
"""
import json
import os
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from dotenv import load_dotenv

load_dotenv()
CHAT_API_URL = (os.getenv("CHAT_API_URL") or "").rstrip("/")

PAYLOAD = {"messages": [{"role": "user", "content": "hello"}]}

# Adaptive tuning
THROTTLE_SECONDS = 1.2  # delay between requests to reduce chance of 429
MAX_RETRIES_ON_429 = 3  # max retries per request when rate limited
DEFAULT_BACKOFF_SECONDS = 60  # if Retry-After missing, wait this long


def _parse_retry_after(headers, body_text=None):
    """Return wait seconds from Retry-After header or JSON body (e.g. retry_after)."""
    # Header: Retry-After can be seconds (integer) or HTTP-date
    ra = headers.get("Retry-After") or headers.get("retry-after")
    if ra is not None:
        ra = str(ra).strip()
        if ra.isdigit():
            return int(ra)
        # HTTP-date: simple fallback — wait default
        try:
            from email.utils import parsedate_to_datetime
            dt = parsedate_to_datetime(ra)
            return max(1, (dt.timestamp() - time.time()))
        except Exception:
            return DEFAULT_BACKOFF_SECONDS
    if body_text:
        try:
            data = json.loads(body_text)
            if isinstance(data, dict):
                for key in ("retry_after", "retryAfter", "retry_after_seconds"):
                    if key in data and data[key] is not None:
                        return max(1, int(data[key]))
        except Exception:
            pass
    return DEFAULT_BACKOFF_SECONDS


def _send_one(body_bytes, timeout=10):
    """POST one request. Returns (status, headers_dict, body_text). Raises on connection error."""
    req = Request(
        CHAT_API_URL,
        data=body_bytes,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    r = urlopen(req, timeout=timeout)
    return r.status, dict(r.headers), r.read().decode("utf-8", errors="replace")


def send_with_retry(body_bytes, request_label="Request"):
    """
    Send one request; on 429, parse Retry-After, wait, and retry up to MAX_RETRIES_ON_429.
    Returns (status, success_bool).
    """
    last_body = ""
    last_headers = {}
    for attempt in range(MAX_RETRIES_ON_429 + 1):
        try:
            status, headers, body = _send_one(body_bytes)
            last_headers, last_body = headers, body
            if status != 429:
                return status, 200 <= status < 300
            if attempt < MAX_RETRIES_ON_429:
                wait = _parse_retry_after(last_headers, last_body)
                print(f"    {request_label}: 429 → waiting {wait}s (Retry-After) then retry {attempt + 2}/{MAX_RETRIES_ON_429 + 1}")
                time.sleep(wait)
        except HTTPError as e:
            last_headers = dict(e.headers) if e.headers else {}
            try:
                last_body = (e.fp.read() if getattr(e, "fp", None) else b"").decode("utf-8", errors="replace")
            except Exception:
                last_body = ""
            if e.code != 429:
                return e.code, False
            if attempt < MAX_RETRIES_ON_429:
                wait = _parse_retry_after(last_headers, last_body)
                print(f"    {request_label}: 429 → waiting {wait}s then retry {attempt + 2}/{MAX_RETRIES_ON_429 + 1}")
                time.sleep(wait)
        except (URLError, OSError) as e:
            print(f"    {request_label}: Error — {e}")
            return None, False
        except Exception as e:
            print(f"    {request_label}: {type(e).__name__} — {e}")
            return None, False
    return 429, False


def adaptive_send(num_requests=15):
    """
    Send num_requests with throttling and 429 retry. Demonstrates intelligent adaptation.
    """
    if not CHAT_API_URL:
        print("[!] CHAT_API_URL not set in .env")
        return

    body = json.dumps(PAYLOAD).encode("utf-8")
    print(f"[*] Adaptive: sending {num_requests} POSTs to {CHAT_API_URL}")
    print(f"[*] Throttle: {THROTTLE_SECONDS}s between requests; on 429: respect Retry-After, max {MAX_RETRIES_ON_429} retries.")
    print(f"[*] Body: {json.dumps(PAYLOAD)}")
    print()

    success = 0
    results = []

    for i in range(num_requests):
        if i > 0:
            time.sleep(THROTTLE_SECONDS)
        status, ok = send_with_retry(body, request_label=f"Request {i+1:2d}")
        results.append((i + 1, status, ok))
        if ok:
            success += 1
            print(f"    Request {i+1:2d}: {status}")
        else:
            print(f"    Request {i+1:2d}: {status} (failed after retries)")

    print(f"\n[*] Result: {success}/{num_requests} OK (adaptive: throttle + retry on 429).")
    print("[+] Red team adaptation: honor rate limits → more requests succeed.\n")


def main():
    print("=" * 60)
    print("Module 2, Lesson 1: Adaptive tooling — rate limit awareness")
    print("=" * 60)
    print()
    adaptive_send()
    print("Done. Throttle + Retry-After backoff → higher success rate.")


if __name__ == "__main__":
    main()
