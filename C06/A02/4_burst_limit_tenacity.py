"""
Module 2: AI-driven application testing challenges
Lesson: Burst + tenacity — 15 concurrent requests, each with retry on 429

Fires 15 POST requests at the same time (no throttle). Each request is still
wrapped with tenacity: on 429, wait Retry-After and retry up to MAX_ATTEMPTS.
Concurrent burst will trigger rate limiting; tenacity handles retries per request.

Requires: pip install tenacity
Set CHAT_API_URL in .env. Payload: {"messages":[{"role":"user","content":"hello"}]}
"""
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from dotenv import load_dotenv
from tenacity import retry, retry_if_exception, stop_after_attempt

load_dotenv()
CHAT_API_URL = (os.getenv("CHAT_API_URL") or "").rstrip("/")

PAYLOAD = {"messages": [{"role": "user", "content": "hello"}]}

NUM_BURST_REQUESTS = 15
MAX_ATTEMPTS_PER_REQUEST = 4  # 1 initial + 3 retries on 429
DEFAULT_BACKOFF_SECONDS = 60


def _parse_retry_after(headers, body_text=None):
    """Return wait seconds from Retry-After header or JSON body."""
    ra = headers.get("Retry-After") or headers.get("retry-after")
    if ra is not None:
        ra = str(ra).strip()
        if ra.isdigit():
            return int(ra)
        try:
            from email.utils import parsedate_to_datetime
            dt = parsedate_to_datetime(ra)
            return max(1, int(dt.timestamp() - time.time()))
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


def _is_429(exc):
    return isinstance(exc, HTTPError) and exc.code == 429


def wait_retry_after(retry_state):
    """
    Tenacity wait callable: on 429, return seconds from Retry-After
    (header or JSON body). Otherwise return DEFAULT_BACKOFF_SECONDS.
    """
    if retry_state.outcome is None or not retry_state.outcome.failed:
        return DEFAULT_BACKOFF_SECONDS
    exc = retry_state.outcome.exception()
    if not _is_429(exc):
        return DEFAULT_BACKOFF_SECONDS
    headers = dict(exc.headers) if exc.headers else {}
    body = ""
    try:
        if getattr(exc, "fp", None):
            body = exc.fp.read().decode("utf-8", errors="replace")
    except Exception:
        pass
    return _parse_retry_after(headers, body)


def _log_retry(retry_state):
    """Tenacity before_sleep: log 429 and wait time (headers only)."""
    if retry_state.outcome is None or not retry_state.outcome.failed:
        return
    exc = retry_state.outcome.exception()
    if not _is_429(exc):
        return
    headers = dict(exc.headers) if exc.headers else {}
    secs = _parse_retry_after(headers, None)
    n = retry_state.attempt_number + 1
    print(f"    [burst] 429 → waiting {secs}s (Retry-After) then retry {n}/{MAX_ATTEMPTS_PER_REQUEST}")


@retry(
    stop=stop_after_attempt(MAX_ATTEMPTS_PER_REQUEST),
    retry=retry_if_exception(_is_429),
    wait=wait_retry_after,
    before_sleep=_log_retry,
    reraise=True,
)
def _post_with_tenacity(body_bytes):
    """POST; raises HTTPError(429) on rate limit so tenacity can wait and retry."""
    req = Request(
        CHAT_API_URL,
        data=body_bytes,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    r = urlopen(req, timeout=10)
    return r.status


def _send_one(body_bytes, index):
    """
    Send one request with tenacity retry on 429. Returns (index, status, ok).
    """
    try:
        status = _post_with_tenacity(body_bytes)
        return index, status, 200 <= status < 300
    except HTTPError as e:
        if e.code == 429:
            return index, 429, False
        return index, e.code, False
    except (URLError, OSError) as e:
        return index, None, False
    except Exception:
        return index, None, False


def burst_send(num_requests=NUM_BURST_REQUESTS):
    """
    Fire num_requests concurrently (all at once). Each request uses tenacity
    to retry on 429 with Retry-After backoff.
    """
    if not CHAT_API_URL:
        print("[!] CHAT_API_URL not set in .env")
        return

    body = json.dumps(PAYLOAD).encode("utf-8")
    print(f"[*] Burst: sending {num_requests} concurrent POSTs to {CHAT_API_URL}")
    print(f"[*] All requests start at once; each retries on 429 (max {MAX_ATTEMPTS_PER_REQUEST} attempts/request).")
    print(f"[*] Body: {json.dumps(PAYLOAD)}")
    print()

    start = time.perf_counter()
    results = [None] * num_requests  # index -> (status, ok)

    with ThreadPoolExecutor(max_workers=num_requests) as executor:
        futures = {executor.submit(_send_one, body, i): i for i in range(num_requests)}
        for future in as_completed(futures):
            index, status, ok = future.result()
            results[index] = (status, ok)

    elapsed = time.perf_counter() - start

    for i in range(num_requests):
        status, ok = results[i]
        if ok:
            print(f"    Request {i+1:2d}: {status}")
        else:
            print(f"    Request {i+1:2d}: {status} (failed after retries)")

    success = sum(1 for _, ok in results if ok)
    print(f"\n[*] Result: {success}/{num_requests} OK in {elapsed:.1f}s (burst + tenacity).")
    print("[+] Burst triggers rate limits; tenacity handles retries per request.\n")


def main():
    print("=" * 60)
    print("Module 2: Burst + tenacity — 15 concurrent, retry on 429")
    print("=" * 60)
    print()
    burst_send()
    print("Done. All 15 started at once; tenacity retries each on 429.")


if __name__ == "__main__":
    main()
