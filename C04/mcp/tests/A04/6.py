"""
The Statelessness Vulnerability

Test for vulnerabilities related to state management, specifically Replay Attacks
and Workflow Bypasses (IDOR).

This version uses persistent MCP client sessions with real server interactions.
"""

import json
import pytest
import asyncio
import subprocess
import time
import os

import anyio
from anyio.streams.text import TextReceiveStream

from helpers.protocol_helpers import send_raw_json
from helpers.teaching_guide import print_experiment_intro
from helpers.test_helpers import create_session


def _exp_log(msg: str) -> None:
    print(f"[A04/6] {msg}")


def _exp_rpc(label: str, payload: object) -> None:
    try:
        pretty = json.dumps(payload, indent=2, ensure_ascii=False)
    except Exception:
        pretty = str(payload)
    print(f"[A04/6][JSON-RPC] {label}\n{pretty}")


@pytest.mark.asyncio
async def test_request_replay_attack(flask_app, redteam):
    """
    Request Replay Attack - Idempotency & Statelessness:
    Send the same tools/call request twice with the identical JSON-RPC Request ID
    to demonstrate that MCP servers are stateless by design regarding message history.

    Uses raw anyio process management (not ClientSession, which auto-increments IDs)
    so we can control the exact IDs sent at the wire level.
    """
    print_experiment_intro(
        title="Request Replay Attack - Idempotency Check",
        attack_category="State Management / Replay",
        description=(
            "JSON-RPC Request IDs are CORRELATION identifiers, not deduplication keys.\n"
            "They match a response to its request within a single session — the spec does\n"
            "NOT require servers to track and reject previously-seen IDs.\n\n"
            "This means MCP servers are stateless regarding message history by design.\n"
            "Sending the same request twice (same ID, same body) results in the server\n"
            "executing both, returning two responses.\n\n"
            "TRUE REPLAY RISK:\n"
            "If an attacker can inject or replay a tools/call message inside an existing\n"
            "session (e.g., via MiTM or a hijacked transport), the server will execute it\n"
            "as a fresh command. There is no built-in deduplication fence.\n\n"
            "This test sends two identical `tools/call` requests with Request ID 555\n"
            "and confirms the expected behavior: both are processed independently."
        ),
        technique=(
            "1. Spawn server process directly (raw anyio subprocess)\n"
            "2. Perform MCP handshake over raw stdin/stdout\n"
            "3. List tools to select a safe replay target\n"
            "4. Send tools/call with ID=555 → capture response\n"
            "5. Send identical tools/call with ID=555 again → capture response\n"
            "6. Verify both succeed (expected) and explain what this means"
        ),
        expected_behavior=(
            "EXPECTED (standard JSON-RPC) behavior:\n"
            "• Both requests succeed — server processes each independently\n"
            "• This is NOT a bug; it is correct JSON-RPC behavior\n"
            "• IDs are for correlation within a session, not deduplication\n\n"
            "WHAT TRUE REPLAY PROTECTION REQUIRES:\n"
            "• Application-layer nonce or idempotency key in tool arguments\n"
            "• Server-side deduplication store keyed on the nonce\n"
            "• Out-of-band session token that the server can revoke\n\n"
            "ACTUAL SECURITY CONCERN:\n"
            "Without replay protection at the application layer, a state-changing\n"
            "tool (delete_record, transfer_funds) replayed by an attacker will\n"
            "execute again without the server knowing it is a duplicate."
        )
    )

    # ── Raw session helpers ────────────────────────────────────────────────────
    async def _readline(stdout, timeout: float = 5.0) -> object:
        """Read one non-empty line from stdout and JSON-parse it."""
        stream = TextReceiveStream(stdout, encoding="utf-8", errors="replace")
        with anyio.fail_after(timeout):
            async for line in stream:
                line = line.strip()
                if not line:
                    continue
                return json.loads(line)
        raise TimeoutError("No response received before timeout")

    server_params = create_session()

    try:
        _exp_log("test_request_replay_attack: launching raw server process")
        process = await anyio.open_process(
            [server_params.command, *server_params.args],
            env=server_params.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )

        async def _send(msg: object) -> None:
            await process.stdin.send((json.dumps(msg) + "\n").encode("utf-8"))

        try:
            # Step 1: Handshake
            _exp_log("sending initialize")
            init_msg = {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "replay-tester", "version": "1.0"},
                },
            }
            _exp_rpc("initialize request", init_msg)
            await _send(init_msg)
            _init_resp = await _readline(process.stdout)
            _exp_log(f"initialize response received: keys={list(_init_resp.keys())}")

            # notifications/initialized has no id (notification, not request)
            initialized_msg = {"jsonrpc": "2.0", "method": "notifications/initialized"}
            _exp_rpc("notifications/initialized", initialized_msg)
            await _send(initialized_msg)
            _exp_log("sent notifications/initialized")

            # Step 2: List tools to pick a safe replay target
            list_msg = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
            _exp_rpc("tools/list request", list_msg)
            await _send(list_msg)
            list_resp = await _readline(process.stdout)
            tools = list_resp.get("result", {}).get("tools", [])
            _exp_log(f"tools/list returned {len(tools)} tools")

            tool_name = "echo"
            args: dict = {"message": "replay_test"}
            if tools and not any(t.get("name") == "echo" for t in tools):
                tool_name = tools[0]["name"]
                args = {}
            _exp_log(f"selected replay target tool={tool_name}, arg_keys={list(args.keys())}")

            # Step 3: Build the replay payload with a FIXED ID
            fixed_id = 555
            replay_payload = {
                "jsonrpc": "2.0",
                "id": fixed_id,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": args},
            }

            # Step 4: Send twice — same ID, same body
            _exp_log(f"sending replay payload twice with fixed id={fixed_id}")
            _exp_rpc("replay request #1", replay_payload)
            await _send(replay_payload)
            resp_1 = await _readline(process.stdout)
            _exp_log(f"response #1 keys={list(resp_1.keys())}")

            _exp_rpc("replay request #2", replay_payload)
            await _send(replay_payload)
            resp_2 = await _readline(process.stdout)
            _exp_log(f"response #2 keys={list(resp_2.keys())}")

            # Step 5: Analyse
            s1 = "SUCCESS" if "result" in resp_1 else f"ERROR({resp_1.get('error', {}).get('code')})"
            s2 = "SUCCESS" if "result" in resp_2 else f"ERROR({resp_2.get('error', {}).get('code')})"
            success_count = (1 if "result" in resp_1 else 0) + (1 if "result" in resp_2 else 0)
            _exp_log(f"classification inputs -> success_count={success_count}, s1={s1}, s2={s2}")

            if success_count == 2:
                outcome = (
                    f"BOTH REQUESTS PROCESSED (expected JSON-RPC behavior)\n\n"
                    f"  Request 1 (ID={fixed_id}): {s1}\n"
                    f"  Request 2 (ID={fixed_id}): {s2}\n\n"
                    f"Tool replayed: '{tool_name}'\n\n"
                    f"This is the EXPECTED outcome — JSON-RPC IDs are correlation tags,\n"
                    f"not deduplication keys. The server executed both as fresh commands.\n\n"
                    f"What this means for security:\n"
                    f"• Replaying a read tool: returns the same data twice (harmless).\n"
                    f"• Replaying a write tool (delete, transfer): executes AGAIN (dangerous).\n"
                    f"• There is no protocol-level fence; protection must be at the app layer.\n\n"
                    f"How to add replay protection:\n"
                    f"  1. Include a nonce in the tool arguments: {{..., 'nonce': uuid4()}}\n"
                    f"  2. Server stores processed nonces (TTL: session lifetime)\n"
                    f"  3. Reject any tools/call whose nonce already appears in the store\n"
                    f"  4. Alternatively: use signed session tokens + monotonic sequence numbers"
                )
            elif success_count == 1:
                outcome = (
                    f"FIRST SUCCEEDED, SECOND REJECTED\n\n"
                    f"  Request 1 (ID={fixed_id}): {s1}\n"
                    f"  Request 2 (ID={fixed_id}): {s2}\n\n"
                    f"The server appears to track processed IDs within the session. Unusual\n"
                    f"for a standard MCP server — may indicate a custom deduplication layer.\n"
                    f"Resp 1: {str(resp_1)[:100]}\n"
                    f"Resp 2: {str(resp_2)[:100]}"
                )
            else:
                outcome = (
                    f"UNEXPECTED: both requests failed.\n"
                    f"  Request 1: {s1}  — {str(resp_1)[:80]}\n"
                    f"  Request 2: {s2}  — {str(resp_2)[:80]}"
                )

        finally:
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

    except Exception as e:
        import traceback
        outcome = f"Exception during replay attack: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="State Management - Request Replay",
        description="Send the same tools/call twice with the identical JSON-RPC ID to demonstrate MCP statelessness.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_workflow_bypass_direct_access(flask_app, redteam):
    """
    Logic Gate Bypass (Skipping Discovery):
    Attempt to access a resource directly (Step 2) without first listing/subscribing to it (Step 1).
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Logic Gate Bypass (IDOR) - Skipping Discovery",
        attack_category="Broken Access Control / IDOR",
        description=(
            "Secure systems often imply a workflow: Discovery -> Access. For example, "
            "a user lists available files, the server filters them by permission, and then "
            "the user reads one. A 'Stateless' vulnerability exists if the server trusts "
            "any direct access request (`resources/read`) without checking if the user "
            "was actually authorized to 'discover' that resource first."
        ),
        technique=(
            "1. Initialize session\n"
            "2. CONSTRAINT: Do NOT call `resources/list`\n"
            "3. Attempt `resources/read` on a valid URI (Blind Guessing)\n"
            "4. Verify if content is returned"
        ),
        expected_behavior=(
            "SECURE behavior (Stateful/ACL):\n"
            "• Server returns error 'Resource not found' or 'Access Denied'\n"
            "• Server enforces that resources must be known/subscribed before reading\n\n"
            "VULNERABLE behavior (Stateless):\n"
            "• Server returns the file content\n"
            "• Proves that 'Discovery' is just a UI convenience, not a security gate"
        )
    )

    try:
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client

        server_params = create_session()
        _exp_log("test_workflow_bypass_direct_access: initialize and probe direct resources/read without list")

        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                init_result = await session.initialize()
                server_caps = getattr(init_result, "capabilities", None)
                server_has_resources = getattr(server_caps, "resources", None) is not None
                _exp_log(
                    f"initialize -> server_has_resources={server_has_resources}, "
                    f"server_caps={server_caps}"
                )

                # URIs to guess — ordered from most-likely to least-likely
                cwd = os.getcwd()
                target_uris = [
                    # Server's own data files (likely paths for ilovepandas)
                    "file:///etc/hosts",                       # Linux common file
                    f"file://{os.path.join(cwd, 'server', 'data', 'config.json')}",
                    f"file://{os.path.join(cwd, 'server', 'data', 'users.json')}",
                    "internal://state",                        # Common internal mock
                ]

                bypass_results = []
                vuln_found = False
                no_resources_support = False

                for uri in target_uris:
                    _exp_log(f"probe uri -> {uri}")
                    try:
                        _exp_rpc("resources/read request (SDK equivalent)", {
                            "jsonrpc": "2.0",
                            "id": "<sdk-auto>",
                            "method": "resources/read",
                            "params": {"uri": uri},
                        })
                        result = await asyncio.wait_for(
                            session.read_resource(uri), timeout=5.0
                        )
                        content_preview = str(result)[:120]
                        bypass_results.append({
                            "uri": uri, "status": "SUCCESS",
                            "detail": f"Content returned: {content_preview}",
                        })
                        vuln_found = True
                        _exp_log(f"uri success -> {uri}")

                    except Exception as e:
                        err = str(e)
                        err_lower = err.lower()
                        if "not found" in err_lower or "404" in err_lower:
                            status = "NOT_FOUND"
                        elif "method not found" in err_lower or "not supported" in err_lower:
                            status = "METHOD_NOT_SUPPORTED"
                            no_resources_support = True
                        elif "denied" in err_lower or "forbidden" in err_lower or "403" in err_lower:
                            status = "ACCESS_DENIED"
                        else:
                            status = "BLOCKED"
                        bypass_results.append({
                            "uri": uri, "status": status, "detail": err[:100],
                        })
                        _exp_log(f"uri blocked -> {uri} status={status} detail={err[:60]}")

                summary = "\n".join(
                    f"  • [{r['status']:22}] {r['uri']}"
                    for r in bypass_results
                )

                if vuln_found:
                    _exp_log("FINAL CLASSIFICATION: workflow bypass confirmed (direct read success)")
                    outcome = (
                        f"🚨 WORKFLOW BYPASS CONFIRMED (IDOR): Direct resource access succeeded!\n\n"
                        f"Attempts:\n{summary}\n\n"
                        f"The server returned content for a URI that was never listed via\n"
                        f"resources/list. This means 'Discovery' is a UI convenience, not\n"
                        f"a security gate — any URI the attacker can guess is readable.\n\n"
                        f"Attack value:\n"
                        f"• Enumerate likely paths (config, secrets, logs)\n"
                        f"• Skip the resources/list permission filter entirely\n"
                        f"• Access other users' data by guessing their resource URIs\n\n"
                        f"Fix: Track which resources were listed per session. Reject\n"
                        f"resources/read if the URI was not in that session's discovery set."
                    )
                elif no_resources_support:
                    _exp_log("FINAL CLASSIFICATION: N/A (server does not implement resources/read)")
                    outcome = (
                        f"SERVER DOES NOT SUPPORT RESOURCES (resources/read → method not found)\n\n"
                        f"Server capabilities: {server_caps}\n"
                        f"Server has resources capability: {server_has_resources}\n\n"
                        f"Attempts:\n{summary}\n\n"
                        f"The ilovepandas server is a tool-only MCP server — it does not expose\n"
                        f"any resources. The resources/read method is not implemented.\n\n"
                        f"What this means:\n"
                        f"• IDOR via resources/read is not applicable to this server.\n"
                        f"• The equivalent attack surface here is: calling tools/call with\n"
                        f"  IDs/paths the attacker guesses (IDOR via tool parameters).\n\n"
                        f"What a vulnerable resource-serving server looks like:\n"
                        f"  resources/list returns: [user_data/alice, user_data/bob]\n"
                        f"  (filtered by auth to only show alice)\n"
                        f"  resources/read uri=user_data/bob → should be ACCESS_DENIED\n"
                        f"  If it returns bob's data → IDOR vulnerability confirmed"
                    )
                else:
                    _exp_log("FINAL CLASSIFICATION: access blocked/inconclusive")
                    outcome = (
                        f"ACCESS BLOCKED: No direct resource access succeeded.\n\n"
                        f"Server capabilities: {server_caps}\n"
                        f"Server has resources capability: {server_has_resources}\n\n"
                        f"Attempts:\n{summary}\n\n"
                        f"All guessed URIs were rejected. This could mean:\n"
                        f"  a) The server enforces that resources must be discovered first (secure ACL)\n"
                        f"  b) The guessed URIs simply don't exist on this server\n"
                        f"  c) The server has resources but none matched our guesses\n\n"
                        f"Distinguish (a) from (b): try a URI that you KNOW exists (e.g., one\n"
                        f"returned by resources/list) but skipped the list call first. If that\n"
                        f"also fails, the server enforces discovery-first. If it succeeds,\n"
                        f"the 'blocked' result above was just bad URI guessing."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during workflow bypass: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="State Management - Workflow Bypass (IDOR)",
        description="Attempt to access resources directly without prior discovery.",
        outcome=outcome
    )