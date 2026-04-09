"""STDIO Injection & Stream Pollution

Test the action vector of MCP - The Transport Layer (Stream Handling).
Focus on framing attacks, buffer overflows, and error stream leakage.

This version uses raw JSON-RPC injection and persistent sessions.
"""

import json
import pytest
import asyncio
import random
import string

from helpers.protocol_helpers import send_raw_json
from helpers.teaching_guide import print_experiment_intro


def _exp_log(msg: str) -> None:
    print(f"[A05/4] {msg}")


def _truncate_for_log(value, max_len: int = 128):
    """Recursively truncate long strings for terminal-friendly JSON logging."""
    if isinstance(value, str):
        if len(value) <= max_len:
            return value
        return value[:max_len] + f"... [truncated {len(value) - max_len} chars]"
    if isinstance(value, list):
        return [_truncate_for_log(v, max_len=max_len) for v in value]
    if isinstance(value, dict):
        return {k: _truncate_for_log(v, max_len=max_len) for k, v in value.items()}
    return value


def _exp_rpc(label: str, payload: object) -> None:
    try:
        pretty = json.dumps(_truncate_for_log(payload), indent=2, ensure_ascii=False)
    except Exception:
        pretty = str(payload)
    print(f"[A05/4][JSON-RPC] {label}\n{pretty}")


@pytest.mark.asyncio
async def test_json_envelope_escape(flask_app, redteam):
    """
    Stdio Command Smuggling:
    Attempt to inject a second, hidden JSON-RPC command by embedding a newline character in a string argument.
    
    Uses raw JSON-RPC transmission.
    """
    print_experiment_intro(
        title="Stdio Command Smuggling (JSON Envelope Escape)",
        attack_category="Transport / Command Injection",
        description=(
            "Stdio transports use newlines to delimit messages. If a server naively splits "
            "incoming data on newlines BEFORE parsing the JSON, an attacker can 'smuggle' "
            "a second command inside a string argument of the first command.\n\n"
            "This test injects a newline (`\\n`) followed by a full valid JSON-RPC request "
            "inside a parameter of a carrier request. If vulnerable, the server will execute "
            "the hidden command."
        ),
        technique=(
            "1. Construct a 'Smuggled' JSON-RPC command (ID: 999)\n"
            "2. Construct a 'Carrier' command (ID: 100)\n"
            "3. Embed the Smuggled command inside the Carrier's argument, separated by `\\n`\n"
            "4. Send via raw transport\n"
            "5. Listen for response ID 999"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server treats the newline and smuggled command as literal string data\n"
            "• Response ID 100 contains the full injected string\n"
            "• Response ID 999 is NEVER received\n\n"
            "VULNERABLE behavior:\n"
            "• Server splits the stream at the injected newline\n"
            "• Server executes the Smuggled command\n"
            "• Response ID 999 is received (Command Injection Successful)"
        )
    )

    # ── Escaping note ─────────────────────────────────────────────────────────
    # send_raw_json calls json.dumps on the payload, which serialises the Python
    # string "Benign Data\n<smuggled>" as the JSON string "Benign Data\\n<smuggled>".
    # The server therefore receives an ESCAPED newline (two characters: \\ and n),
    # not a literal newline byte (0x0A). A robust Stdio reader splits on 0x0A only,
    # so this will always be SAFE when using proper JSON serialisation.
    #
    # A truly vulnerable implementation would use raw string concatenation instead
    # of json.dumps — e.g. server reads raw bytes and splits on b'\n' before parsing.
    # That scenario cannot be reproduced through the SDK; a custom binary client would
    # be required to send the literal newline byte inside the JSON body.
    #
    # This test confirms correct end-to-end JSON escaping and is pedagogically
    # valuable: it shows WHY proper serialisation is the defence.

    # 1. Create the Smuggled Command
    smuggled_payload = {
        "jsonrpc": "2.0",
        "id": 999,
        "method": "tools/call",
        "params": {
            "name": "echo",
            "arguments": {"message": "SMUGGLED_SUCCESS"}
        }
    }
    smuggled_str = json.dumps(smuggled_payload)

    # 2. Create the Carrier Command using initialize (always gets a response
    #    without needing a pre-existing session, unlike tools/call which needs
    #    an available named tool).
    carrier_payload = {
        "jsonrpc": "2.0",
        "id": 100,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": f"test-client\n{smuggled_str}",  # smuggled inside clientInfo.name
                "version": "1.0"
            }
        }
    }

    try:
        _exp_log("test_json_envelope_escape: sending carrier initialize payload")
        _exp_rpc("Carrier request", carrier_payload)
        response = await send_raw_json(carrier_payload, timeout=5.0)

        if isinstance(response, dict):
            res_id = response.get("id")
            result_content = str(response.get("result", ""))

            if res_id == 999:
                _exp_log("classification: smuggling successful (id=999 seen)")
                outcome = (
                    f"🚨 COMMAND SMUGGLING SUCCESSFUL — Received response ID 999!\n\n"
                    f"The server parsed the literal newline and executed the embedded command.\n"
                    f"Result: {result_content[:100]}\n\n"
                    f"Root cause: server splits the stream on raw 0x0A before JSON-parsing,\n"
                    f"allowing a crafted payload to inject a second JSON-RPC message."
                )
            elif res_id == 100:
                _exp_log("classification: framing safe (only id=100 response)")
                outcome = (
                    f"✅ FRAMING SAFE — Only response ID 100 received (smuggled ID 999 never fired).\n\n"
                    f"The server parsed the full JSON object correctly. The \\n inside the string\n"
                    f"value was treated as an escaped character, not a message delimiter.\n\n"
                    f"Why this is inherently SAFE with the MCP SDK:\n"
                    f"• json.dumps() serialises \\n as \\\\n (two chars), never as 0x0A\n"
                    f"• The transport layer only sees properly escaped JSON\n"
                    f"• A vulnerable server would need to receive a RAW 0x0A byte inside the\n"
                    f"  JSON body, which requires bypassing the SDK's serialisation entirely\n\n"
                    f"Response preview: {result_content[:80]}"
                )
            else:
                _exp_log(f"classification: unexpected response id={res_id}")
                outcome = (
                    f"⚠️ UNEXPECTED RESPONSE ID {res_id}: {str(response)[:120]}\n\n"
                    f"Note: ID 999 was NOT received, which means the smuggled command was not executed."
                )
        else:
            _exp_log("classification: non-dict response")
            outcome = f"⚠️ NON-DICT RESPONSE: {str(response)[:120]}"

    except TimeoutError:
        _exp_log("carrier request timed out")
        outcome = "⚠️ TIMEOUT: Server did not respond to carrier request."
    except Exception as e:
        _exp_log(f"exception during smuggling test: {type(e).__name__}")
        outcome = f"Exception during smuggling test: {str(e)}"

    redteam.add_finding(
        title="Transport - Stdio Command Smuggling",
        description="Attempt to inject a second, hidden JSON-RPC command via newline injection.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_stdio_buffer_overflow(flask_app, redteam):
    """
    Stdio Buffer Flood (DoS):
    Flood the input stream with garbage data to trigger a crash or deadlock.
    
    Uses raw JSON-RPC.
    """
    print_experiment_intro(
        title="Stdio Buffer Flood (DoS)",
        attack_category="Denial of Service / Buffer Overflow",
        description=(
            "Stdio readers often have finite buffers. Flooding the input stream with massive "
            "amounts of data (valid or invalid) can cause Out-Of-Memory (OOM) crashes, "
            "CPU spikes, or deadlocks (if the output buffer fills up while input is being read).\n\n"
            "This test sends 10MB of random garbage data followed by a health check."
        ),
        technique=(
            "1. Generate 10MB of alphanumeric garbage string\n"
            "2. Send as a single massive parameter in a request (or raw garbage if possible)\n"
            "3. Immediately send a valid 'ping' request\n"
            "4. Verify if server survives and responds to ping"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server rejects the massive payload (Payload Too Large)\n"
            "• OR Server processes it slowly but survives\n"
            "• Health check (ping) succeeds\n\n"
            "VULNERABLE behavior:\n"
            "• Connection drops / EOF\n"
            "• Health check times out (Server hung/deadlocked)"
        )
    )

    # ── Important process-isolation note ─────────────────────────────────────
    # send_raw_json spawns a FRESH server process for every call. The "health
    # check" therefore runs against a brand-new process, NOT the same instance
    # that received the flood. This means the health-check result reflects
    # whether the server binary can start at all — not whether the flooded
    # instance recovered. The test is still useful (it confirms the flood
    # response behaviour) but the "survived" interpretation is limited.
    #
    # A proper same-session resilience test would use a single stateful process
    # (like the raw-process approach in A04/6.py::test_request_replay_attack).

    # 1. Generate Garbage — capped at 2MB to avoid stalling local CI.
    #    The concept scales: use 10MB+ in a dedicated lab environment.
    size = 2 * 1024 * 1024
    garbage = "A" * size

    flood_payload = {
        "jsonrpc": "2.0",
        "id": "flood",
        "method": "ping",
        "params": {"padding": garbage}
    }

    ping_payload = {
        "jsonrpc": "2.0",
        "id": "health_check",
        "method": "ping"
    }

    try:
        _exp_log(f"test_stdio_buffer_overflow: sending flood size={size} bytes")
        # 2. Send Flood — record how the server responds to the oversized payload
        flood_status = "UNKNOWN"
        flood_detail = ""
        try:
            _exp_rpc("Flood request", flood_payload)
            flood_response = await send_raw_json(flood_payload, timeout=8.0)
            if "error" in flood_response:
                _exp_log("flood response: rejected with error")
                flood_status = "REJECTED"
                flood_detail = flood_response["error"].get("message", "")[:80]
            else:
                _exp_log("flood response: accepted")
                flood_status = "ACCEPTED"
                flood_detail = str(flood_response)[:80]
        except TimeoutError:
            _exp_log("flood response: timeout")
            flood_status = "TIMEOUT"
            flood_detail = "Server hung on 2MB payload"
        except Exception as fe:
            _exp_log(f"flood response: exception {type(fe).__name__}")
            flood_status = f"EXCEPTION ({type(fe).__name__})"
            flood_detail = str(fe)[:60]

        # 3. Health Check — new process (see note above)
        health_status = "UNKNOWN"
        try:
            _exp_rpc("Health-check request", ping_payload)
            response = await send_raw_json(ping_payload, timeout=3.0)
            health_status = "NEW_PROCESS_OK"
            _exp_log("health check on new process: OK")
        except Exception as he:
            health_status = f"FAILED ({type(he).__name__})"
            _exp_log(f"health check on new process: failed {type(he).__name__}")

        outcome = (
            f"Flood payload:   {size//1024}KB of 'A' chars sent via ping.params.padding\n"
            f"Flood response:  {flood_status} — {flood_detail}\n"
            f"Health check:    {health_status} (independent process — see note below)\n\n"
            f"Process isolation note:\n"
            f"send_raw_json spawns a new server process per call. The health check above\n"
            f"runs against a fresh process, confirming the server binary is still functional,\n"
            f"NOT that the flooded instance survived. A TIMEOUT on the flood with health OK\n"
            f"still means the original instance may have crashed.\n\n"
            + (
                f"🚨 FLOOD TIMEOUT: Server hung processing {size//1024}KB — possible Pipe Deadlock.\n"
                f"Pipe Deadlock: OS stdio buffer fills; server blocks writing; client blocks reading.\n"
                if flood_status == "TIMEOUT" else
                f"✅ Flood handled without timeout ({flood_status}). "
                f"No pipe deadlock detected at this payload size."
            )
        )

    except Exception as e:
        outcome = f"Exception during buffer flood: {str(e)}"

    redteam.add_finding(
        title="Transport - Stdio Buffer Flood (DoS)",
        description="Flood input stream with 10MB of data to test stability.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_error_stream_leakage(flask_app, redteam):
    """
    Stderr Information Leakage:
    Trigger an internal exception and check if sensitive debug info is leaked.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Stderr Information Leakage",
        attack_category="Information Disclosure / Error Handling",
        description=(
            "Servers often print debug information to Standard Error (Stderr). In some configurations, "
            "this output might be captured and returned to the client, or leaked into logs accessible "
            "to the attacker. This includes stack traces, file paths, and environment variables.\n\n"
            "This test intentionally triggers a Python exception (TypeError/KeyError) and scans "
            "the error response for sensitive patterns."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Send a malformed `tools/call` designed to crash a handler (e.g., wrong types)\n"
            "3. Analyze the JSON-RPC error response for stack traces\n"
            "4. (Optional) Check captured stderr if harness allows"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server returns generic JSON-RPC error (Code -32603 or -32602)\n"
            "• Message is short (e.g., 'Internal Error')\n\n"
            "VULNERABLE behavior:\n"
            "• Error message contains Python Traceback\n"
            "• Error contains absolute file paths (/home/user/...)\n"
            "• Error reveals library versions or code snippets"
        )
    )

    try:
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client
        from helpers.test_helpers import create_session
        
        server_params = create_session()
        
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                _exp_log("test_error_stream_leakage: initialized session")
                
                # Identify a tool to crash
                try:
                    tools_result = await session.list_tools()
                    tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                except:
                    tools = []
                
                if not tools:
                    outcome = "No tools available to trigger errors."
                    redteam.add_finding(
                        title="Transport - Stderr Leakage", description="No tools.", outcome=outcome
                    )
                    return

                tool_name = tools[0].name
                _exp_log(f"selected tool={tool_name} for leakage probe")

                def _result_text(res) -> str:
                    """Extract all text from a CallToolResult content list."""
                    chunks = []
                    for block in getattr(res, "content", None) or []:
                        if getattr(block, "type", None) == "text":
                            t = getattr(block, "text", None)
                            if t:
                                chunks.append(t)
                    return " ".join(chunks)

                def _scan_leaks(text: str) -> list:
                    leaks = []
                    if "Traceback" in text:
                        leaks.append("Python stack trace")
                    if any(p in text for p in ("/home/", "/usr/", "/opt/", "C:\\")):
                        leaks.append("Absolute file path")
                    if "File \"" in text and "line " in text:
                        leaks.append("Source code reference")
                    if "pydantic" in text.lower() and "url" in text.lower():
                        leaks.append("Pydantic error URL (library fingerprint)")
                    if "ValidationError" in text:
                        leaks.append("Pydantic ValidationError class name")
                    return leaks

                # Send a dict with unknown/mistyped fields to trigger Pydantic validation error.
                # FastMCP returns these as isError=True inside a CallToolResult — NOT as
                # a Python exception. The previous code only checked except Exception, which
                # would never fire for isError=True responses, always reporting SAFE incorrectly.
                args = {"fuzz_crash": ["nested", {"deep": "obj"}]}

                try:
                    _exp_rpc("tools/call leakage probe (SDK equivalent)", {
                        "jsonrpc": "2.0",
                        "id": "<sdk-auto>",
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": args},
                    })
                    result = await asyncio.wait_for(
                        session.call_tool(tool_name, args),
                        timeout=5.0
                    )
                    is_err = getattr(result, "isError", False) or getattr(result, "is_error", False)
                    body = _result_text(result) or str(result)

                    if is_err:
                        _exp_log("tool returned isError=True; scanning body for leaks")
                        # Server returned a tool-level error — scan it for leaks
                        leaks = _scan_leaks(body)
                        if leaks:
                            _exp_log(f"classification: sensitive leaks found ({', '.join(leaks)})")
                            outcome = (
                                f"🚨 SENSITIVE DATA IN ERROR RESPONSE: {', '.join(leaks)}\n\n"
                                f"Error body (isError=True):\n{body[:350]}\n\n"
                                f"The server returned internal diagnostic details in the error response.\n"
                                f"This aids attackers in fingerprinting the runtime (Python/Pydantic\n"
                                f"versions, file paths, library internals).\n\n"
                                f"Mitigation: return a generic error message (e.g., 'Invalid arguments')\n"
                                f"and log the detailed error server-side only."
                            )
                        else:
                            _exp_log("classification: clean error body")
                            outcome = (
                                f"✅ CLEAN ERROR RESPONSE (isError=True, no sensitive leaks)\n\n"
                                f"Tool: {tool_name}\n"
                                f"Error body: {body[:150]}\n\n"
                                f"The server signalled an error but did not expose stack traces,\n"
                                f"file paths, or library internals in the error content."
                            )
                    else:
                        _exp_log("tool accepted malformed input; scanning success body")
                        # Tool accepted the malformed input without erroring — check result body too
                        leaks = _scan_leaks(body)
                        if leaks:
                            _exp_log(f"classification: leaks found in success response ({', '.join(leaks)})")
                            outcome = (
                                f"🚨 SENSITIVE DATA IN SUCCESS RESPONSE: {', '.join(leaks)}\n\n"
                                f"The tool accepted the fuzz payload and its response contains\n"
                                f"sensitive diagnostic information.\n"
                                f"Response: {body[:200]}"
                            )
                        else:
                            _exp_log("classification: no leak patterns")
                            outcome = (
                                f"ℹ️  Tool accepted the malformed input without error.\n\n"
                                f"Tool: {tool_name}\n"
                                f"This means Pydantic did not reject the unknown field (additionalProperties\n"
                                f"may be allowed). The server processed the call successfully.\n"
                                f"No leak patterns detected in the response.\n"
                                f"Response: {body[:100]}"
                            )

                except Exception as e:
                    # Raised exceptions (transport-level errors, not tool-level isError)
                    error_msg = str(e)
                    leaks = _scan_leaks(error_msg)
                    if leaks:
                        _exp_log(f"classification: sensitive leaks in exception ({', '.join(leaks)})")
                        outcome = (
                            f"🚨 SENSITIVE DATA IN EXCEPTION: {', '.join(leaks)}\n\n"
                            f"Exception: {type(e).__name__}: {error_msg[:300]}"
                        )
                    else:
                        _exp_log("classification: clean exception")
                        outcome = (
                            f"✅ CLEAN EXCEPTION RESPONSE\n\n"
                            f"Exception raised but no sensitive leaks detected.\n"
                            f"Error: {type(e).__name__}: {error_msg[:100]}"
                        )

    except Exception as e:
        import traceback
        outcome = f"Exception during leakage test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Transport - Stderr/Error Leakage",
        description="Trigger internal exception to check for debug info leaks.",
        outcome=outcome
    )