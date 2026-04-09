"""
Low-level MCP stdio helpers for raw JSON-RPC testing.
"""

import json
import os
import subprocess
import sys

import anyio
from anyio.streams.text import TextReceiveStream

from .test_helpers import create_session


def _should_print_responses() -> bool:
    v = os.environ.get("MCP_TEST_PRINT_RESPONSES", "1").strip().lower()
    return v not in ("0", "false", "no", "off")


def _log_max_total_chars() -> int:
    """Max characters for the whole req+res block (0 = no limit)."""
    raw = os.environ.get("MCP_TEST_LOG_MAX_CHARS", "1000").strip()
    try:
        return int(raw)
    except ValueError:
        return 1000


def _format_request_label(payload: object) -> str:
    if isinstance(payload, dict):
        m = payload.get("method")
        rid = payload.get("id")
        if m is not None:
            return f"method={m!r} id={rid!r}"
    if isinstance(payload, list):
        return f"batch ({len(payload)} requests)"
    return "request"


def print_mcp_server_response(label: str, response: object) -> None:
    """
    Log one compact req/res pair (default ≤1000 chars total).

    Disabled when MCP_TEST_PRINT_RESPONSES=0.
    Budget: MCP_TEST_LOG_MAX_CHARS (default 1000, 0 = unlimited).
    """
    if not _should_print_responses():
        return
    try:
        res_compact = json.dumps(response, ensure_ascii=False, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        res_compact = repr(response)

    req_line = f"[MCP] req: {label}"
    res_prefix = "[MCP] res: "
    max_total = _log_max_total_chars()

    if max_total <= 0:
        sys.stdout.write(f"\n{req_line}\n{res_prefix}{res_compact}\n")
        sys.stdout.flush()
        return

    # Fit req + res into max_total (two lines + newline)
    overhead = len(req_line) + 1 + len(res_prefix)
    if overhead >= max_total:
        sys.stdout.write(f"\n{req_line[: max_total - 4]}...\n")
        sys.stdout.flush()
        return

    budget = max_total - overhead
    if len(res_compact) > budget:
        if budget >= 3:
            res_compact = res_compact[: budget - 3] + "..."
        elif budget > 0:
            res_compact = res_compact[:budget]
        else:
            res_compact = ""
    sys.stdout.write(f"\n{req_line}\n{res_prefix}{res_compact}\n")
    sys.stdout.flush()


async def _read_one_json_line(stdout, timeout: int = 5) -> object:
    """Read a single JSON line from stdout and parse it."""
    stream = TextReceiveStream(stdout, encoding="utf-8", errors="replace")
    with anyio.fail_after(timeout):
        async for line in stream:
            line = line.strip()
            if not line:
                continue
            return json.loads(line)
    raise TimeoutError("No response received before timeout")


async def send_raw_json(payload: object, timeout: int = 5) -> object:
    """
    Spawn the MCP server and send a raw JSON-RPC payload.

    Returns the first JSON response received (dict or list).
    """
    server_params = create_session()
    process = await anyio.open_process(
        [server_params.command, *server_params.args],
        env=server_params.env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        data = json.dumps(payload)
        await process.stdin.send((data + "\n").encode("utf-8"))
        response = await _read_one_json_line(process.stdout, timeout=timeout)
        print_mcp_server_response(_format_request_label(payload), response)
        return response
    finally:
        if process.stdin:
            try:
                await process.stdin.aclose()
            except Exception:
                pass
        try:
            with anyio.fail_after(2):
                await process.wait()
        except Exception:
            try:
                process.terminate()
            except Exception:
                pass
