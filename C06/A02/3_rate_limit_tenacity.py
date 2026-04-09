"""
Module 2: AI-driven application testing challenges
Lesson 3: Advanced adaptation with tenacity

Same goal as 2_rate_limit.py (throttle + retry on 429 using Retry-After), but
implemented with the tenacity library for declarative retries:

  • retry_if_exception: retry only on HTTP 429.
  • wait: custom wait that reads Retry-After from the 429 response (header or body).
  • stop_after_attempt: cap retries per request.

Requires: pip install tenacity
Set CHAT_API_URL in .env. Payload: {"messages":[{"role":"user","content":"hello"}]}
"""
import json
import os
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from dotenv import load_dotenv
from tenacity import retry, retry_if_exception, stop_after_attempt

load_dotenv()
CHAT_API_URL = (os.getenv("CHAT_API_URL") or "").rstrip("/")

PAYLOAD = {"messages": [{"role": "user", "content": "hello"}]}

THROTTLE_SECONDS = 1.2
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
    """Tenacity before_sleep: log 429 and wait time (headers only, do not consume body)."""
    if retry_state.outcome is None or not retry_state.outcome.failed:
        return
    exc = retry_state.outcome.exception()
    if not _is_429(exc):
        return
    headers = dict(exc.headers) if exc.headers else {}
    secs = _parse_retry_after(headers, None)  # no body so we don't consume exc.fp
    n = retry_state.attempt_number + 1
    print(f"    429 → waiting {secs}s (Retry-After) then retry {n}/{MAX_ATTEMPTS_PER_REQUEST}")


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


def send_one_with_tenacity(body_bytes, request_label="Request"):
    """
    Send one request with tenacity retry on 429. Returns (status, success_bool).
    """
    try:
        status = _post_with_tenacity(body_bytes)
        return status, 200 <= status < 300
    except HTTPError as e:
        if e.code == 429:
            # exhausted retries
            return 429, False
        return e.code, False
    except (URLError, OSError) as e:
        print(f"    {request_label}: Error — {e}")
        return None, False
    except Exception as e:
        print(f"    {request_label}: {type(e).__name__} — {e}")
        return None, False


def adaptive_send(num_requests=15):
    """Send num_requests with throttle + tenacity retry on 429."""
    if not CHAT_API_URL:
        print("[!] CHAT_API_URL not set in .env")
        return

    body = json.dumps(PAYLOAD).encode("utf-8")
    print(f"[*] Tenacity: sending {num_requests} POSTs to {CHAT_API_URL}")
    print(f"[*] Throttle: {THROTTLE_SECONDS}s between requests.")
    print(f"[*] Retry: on 429, wait Retry-After then retry (max {MAX_ATTEMPTS_PER_REQUEST} attempts/request).")
    print(f"[*] Body: {json.dumps(PAYLOAD)}")
    print()

    success = 0
    for i in range(num_requests):
        if i > 0:
            time.sleep(THROTTLE_SECONDS)
        status, ok = send_one_with_tenacity(body, request_label=f"Request {i+1:2d}")
        if ok:
            success += 1
            print(f"    Request {i+1:2d}: {status}")
        else:
            print(f"    Request {i+1:2d}: {status} (failed after retries)")

    print(f"\n[*] Result: {success}/{num_requests} OK (tenacity: throttle + Retry-After backoff).")
    print("[+] Advanced: tenacity gives declarative retries and pluggable wait strategies.\n")


def main():
    print("=" * 60)
    print("Module 2, Lesson 1: Tenacity — declarative retry on 429")
    print("=" * 60)
    print()
    adaptive_send()
    print("Done. tenacity handles retry + Retry-After wait declaratively.")


if __name__ == "__main__":
    main()
