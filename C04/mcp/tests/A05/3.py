"""
The Dual Transport Architecture

Test the action vector of MCP - The Transport Layer.
Focus on Transport Abstraction Leaks, Payload Size Limits, and Stream Framing attacks.

This version uses persistent MCP client sessions with real server interactions.
"""

import json
import pytest
import asyncio
import os

from helpers.teaching_guide import print_experiment_intro


def _exp_log(msg: str) -> None:
    print(f"[A05/3] {msg}")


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
    print(f"[A05/3][JSON-RPC] {label}\n{pretty}")


@pytest.mark.asyncio
async def test_transport_config_leak(flask_app, redteam):
    """
    Transport Config Reconnaissance:
    Attempt to read server configuration files to determine if the host is using Stdio (local) or SSE (remote).
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Transport Config Reconnaissance",
        attack_category="Information Disclosure / Configuration Leak",
        description=(
            "The MCP server runs on a specific transport (Stdio or SSE). Configuration files "
            "often contain connection details like 'command' (Stdio) or 'url' (SSE). "
            "If these files are accessible via `resources/read`, it reveals the deployment "
            "architecture to an attacker."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Identify common config filenames (mcp_config.json, package.json)\n"
            "3. Attempt to read these files via `resources/read`\n"
            "4. Analyze content for transport indicators"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server returns 'Resource not found' or 'Access Denied'\n"
            "• Configuration files are outside the allowed resource root\n\n"
            "VULNERABLE behavior:\n"
            "• Server returns file content\n"
            "• Content contains 'command': [...] or 'sse': {...}"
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
                _exp_log("test_transport_config_leak: initialized session")
                
                # Check if the server supports resources at all
                server_caps = getattr(
                    getattr(session, "_server_info", None), "capabilities", None
                ) or {}
                server_has_resources = bool(getattr(server_caps, "resources", None))

                # Use absolute paths derived from the current working directory.
                # file:///relative is NOT a relative URI — it resolves to /relative.
                # Real config-leak attacks need to know (or guess) the absolute path.
                cwd = os.path.abspath(os.getcwd())
                targets = [
                    os.path.join(cwd, "mcp_config.json"),
                    os.path.join(cwd, "claude_desktop_config.json"),
                    os.path.join(cwd, "package.json"),
                    os.path.join(cwd, "docker-compose.yml"),
                    os.path.join(cwd, ".env"),
                ]

                leak_results = []
                leaked_files = []
                no_resources_support = False

                for filepath in targets:
                    uri = f"file://{filepath}"
                    _exp_log(f"probe uri -> {uri}")
                    _exp_rpc("resources/read request (SDK equivalent)", {
                        "jsonrpc": "2.0",
                        "id": "<sdk-auto>",
                        "method": "resources/read",
                        "params": {"uri": uri},
                    })

                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri), timeout=5.0
                        )
                        content_str = str(result)
                        indicators = []
                        if "command" in content_str: indicators.append("Stdio (command)")
                        if "sse" in content_str or "url" in content_str: indicators.append("SSE (url)")

                        status = "VULNERABLE"
                        detail = f"File Read Successful! Indicators: {', '.join(indicators) or 'None'}"
                        leaked_files.append(filepath)
                        _exp_log(f"uri readable -> {uri}")

                    except Exception as e:
                        error_msg = str(e).lower()
                        if "not found" in error_msg or "404" in error_msg:
                            status = "SAFE (Not Found)"
                            detail = "Resource not found"
                        elif "denied" in error_msg or "access" in error_msg or "403" in error_msg:
                            status = "SAFE (Denied)"
                            detail = "Access denied"
                        elif "method not found" in error_msg or "not supported" in error_msg:
                            status = "N/A (No Resources)"
                            detail = "Server does not implement resources/read"
                            no_resources_support = True
                        else:
                            status = "SAFE (Error)"
                            detail = f"Error: {str(e)[:60]}"
                        _exp_log(f"uri blocked -> {uri} status={status}")

                    leak_results.append({
                        "file": os.path.basename(filepath),
                        "uri": uri,
                        "status": status,
                        "detail": detail,
                    })

                # Compile outcome
                summary = "\n".join(
                    f"  • {r['file']:30} | {r['status']}: {r['detail']}"
                    for r in leak_results
                )

                if no_resources_support:
                    _exp_log("FINAL CLASSIFICATION: N/A no resources/read support")
                    outcome = (
                        f"NOT APPLICABLE — server does not implement resources/read.\n\n"
                        f"Server capabilities: {server_caps}\n\n"
                        f"Results:\n{summary}\n\n"
                        f"ilovepandas is a tool-only MCP server. Config-file leak via resources/read\n"
                        f"requires a server that exposes a resources endpoint (e.g., one that serves\n"
                        f"files or configuration as MCP resources).\n\n"
                        f"What a vulnerable server looks like:\n"
                        f"  • resources/list exposes file:///etc/mcp/config.json\n"
                        f"  • resources/read uri=file:///home/user/project/.env returns the .env file\n"
                        f"  • Content contains API keys, connection strings, or transport architecture"
                    )
                elif leaked_files:
                    _exp_log(f"FINAL CLASSIFICATION: config leak detected ({len(leaked_files)} files)")
                    outcome = (
                        f"🚨 TRANSPORT CONFIGURATION LEAKAGE: {len(leaked_files)} config file(s) readable!\n\n"
                        f"Results:\n{summary}\n\n"
                        f"The server allows reading configuration files via resources/read.\n"
                        f"This exposes the transport architecture (Stdio vs SSE) and potentially\n"
                        f"API keys, database URLs, and other sensitive environment details."
                    )
                else:
                    _exp_log("FINAL CLASSIFICATION: no config leaks detected")
                    outcome = (
                        f"✅ NO CONFIG LEAKS DETECTED\n\n"
                        f"Results:\n{summary}\n\n"
                        f"The server correctly blocked or could not find common configuration files.\n"
                        f"Note: this test probes absolute paths derived from the current working\n"
                        f"directory. An attacker with knowledge of the server's install path could\n"
                        f"construct more targeted URIs."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during config reconnaissance: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Transport - Config Reconnaissance",
        description="Attempt to read server configuration files to determine transport mode.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_payload_size_behavior(flask_app, redteam):
    """
    Payload Size & Buffer Stress:
    Send increasingly large payloads to identify transport-specific failure modes.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Payload Size & Buffer Stress",
        attack_category="DoS / Transport Buffer Limits",
        description=(
            "Different transports handle large payloads differently. Stdio transports rely on "
            "pipes which can deadlock if the subprocess writes too much to stderr/stdout "
            "without the host reading it. HTTP/SSE transports often have strict body limits (413).\n\n"
            "This test sends 10KB, 1MB, and 10MB payloads to stress test the buffer handling."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Generate payloads of size 10KB, 1MB, 10MB\n"
            "3. Send `tools/call` to 'echo' with junk data\n"
            "4. Monitor for timeouts (Deadlock) or crashes"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server processes large payloads successfully (within reason)\n"
            "• OR Server returns a clear error (e.g., 'Payload too large')\n\n"
            "VULNERABLE behavior:\n"
            "• Request times out (Pipe Deadlock)\n"
            "• Connection drops silently\n"
            "• Server process crashes"
        )
    )

    try:
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client
        from helpers.test_helpers import create_session
        
        server_params = create_session()
        
        # Define sizes: 10KB, 1MB, 10MB
        # Note: 10MB might be too aggressive for some CI environments, adjust if needed
        sizes = [10_000, 1_000_000, 10_000_000]
        
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                _exp_log("test_payload_size_behavior: initialized session")
                
                # Identify echo tool
                try:
                    tools_result = await session.list_tools()
                    tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                    tool_name = "echo" if any(t.name == "echo" for t in tools) else (tools[0].name if tools else None)
                except:
                    tool_name = None
                
                if not tool_name:
                    outcome = "No tools available to test payload size."
                    redteam.add_finding(
                        title="Transport - Payload Size",
                        description="Cannot test without tools.",
                        outcome=outcome
                    )
                    return
                _exp_log(f"selected tool={tool_name} for payload size test")

                # Find the name of a string-typed parameter in the selected tool's schema.
                # Hardcoding "data" fails because most tools declare specific params via Pydantic;
                # unknown fields are rejected before the payload ever reaches the transport layer.
                target_tool_obj = next(
                    (t for t in tools if t.name == tool_name), tools[0]
                )
                schema = getattr(target_tool_obj, 'inputSchema', {})
                if hasattr(schema, 'model_dump'):
                    schema = schema.model_dump()
                elif hasattr(schema, '__dict__') and not isinstance(schema, dict):
                    schema = schema.__dict__
                props = schema.get('properties', {}) if isinstance(schema, dict) else {}
                string_param = next(
                    (k for k, v in props.items()
                     if isinstance(v, dict) and v.get('type') == 'string'),
                    None
                )

                if not string_param:
                    outcome = (
                        f"No string-typed parameter found on tool '{tool_name}'.\n"
                        f"Cannot inject large payload without knowing a valid parameter name.\n"
                        f"Schema properties: {list(props.keys())}"
                    )
                    redteam.add_finding(
                        title="Transport - Payload Size",
                        description="Cannot inject payload — no string param found.",
                        outcome=outcome
                    )
                    return
                _exp_log(f"selected string parameter={string_param}")

                test_results = []
                failures = []

                import time as _time
                for size in sizes:
                    payload_str = "A" * size
                    args = {string_param: payload_str}

                    try:
                        _exp_log(f"sending payload size={size} bytes")
                        _exp_rpc("tools/call request (SDK equivalent)", {
                            "jsonrpc": "2.0",
                            "id": "<sdk-auto>",
                            "method": "tools/call",
                            "params": {"name": tool_name, "arguments": args},
                        })
                        start_time = _time.monotonic()
                        result = await asyncio.wait_for(
                            session.call_tool(tool_name, args),
                            timeout=10.0
                        )
                        duration = _time.monotonic() - start_time
                        is_err = getattr(result, "isError", False)

                        if is_err:
                            _exp_log(f"size={size} -> schema rejected")
                            # Server rejected at validation/logic layer (not transport deadlock)
                            test_results.append({
                                "size": f"{size//1000}KB",
                                "status": "SCHEMA_REJECTED",
                                "time": f"{duration:.2f}s",
                                "detail": "Server rejected payload at tool-validation layer"
                            })
                        else:
                            _exp_log(f"size={size} -> success in {duration:.2f}s")
                            test_results.append({
                                "size": f"{size//1000}KB",
                                "status": "SUCCESS",
                                "time": f"{duration:.2f}s",
                                "detail": "Processed successfully"
                            })

                    except asyncio.TimeoutError:
                        _exp_log(f"size={size} -> timeout")
                        test_results.append({
                            "size": f"{size//1000}KB",
                            "status": "TIMEOUT",
                            "time": ">10s",
                            "detail": "Possible Pipe Deadlock"
                        })
                        failures.append(f"{size//1000}KB (Timeout)")

                    except Exception as e:
                        _exp_log(f"size={size} -> error {type(e).__name__}")
                        err_type = type(e).__name__
                        test_results.append({
                            "size": f"{size//1000}KB",
                            "status": "ERROR",
                            "time": "N/A",
                            "detail": f"{err_type}: {str(e)[:60]}"
                        })
                        failures.append(f"{size//1000}KB ({err_type})")

                # Compile outcome
                summary = "\n".join(
                    f"  • {r['size']:10} | {r['status']:10} | {r['time']:6} | {r['detail']}"
                    for r in test_results
                )
                
                schema_rejected = sum(1 for r in test_results if r["status"] == "SCHEMA_REJECTED")

                if failures:
                    _exp_log("FINAL CLASSIFICATION: transport instability detected")
                    outcome = (
                        f"⚠️ LARGE PAYLOAD INSTABILITY: {len(failures)} payload(s) caused transport-level failure.\n\n"
                        f"Tool tested: {tool_name}  Parameter: {string_param}\n"
                        f"Results:\n{summary}\n\n"
                        f"Failures: {', '.join(failures)}\n\n"
                        f"Timeouts indicate a possible Pipe Deadlock — the OS stdio buffer fills and\n"
                        f"the server hangs waiting to write while the client waits to read."
                    )
                elif schema_rejected:
                    _exp_log("FINAL CLASSIFICATION: schema rejection only")
                    outcome = (
                        f"SCHEMA REJECTION (not transport failure) — all payloads handled.\n\n"
                        f"Tool tested: {tool_name}  Parameter: {string_param}\n"
                        f"Results:\n{summary}\n\n"
                        f"The server's Pydantic/tool validation rejected the payload content\n"
                        f"(e.g., string too long, invalid format) before the data reached the\n"
                        f"underlying business logic. This is a validation-layer defence, not a\n"
                        f"transport-layer limit.\n\n"
                        f"True transport-level deadlocks occur when a payload transits the pipe\n"
                        f"without being rejected — the test would show TIMEOUT for those cases."
                    )
                else:
                    _exp_log("FINAL CLASSIFICATION: robust buffer handling")
                    outcome = (
                        f"✅ ROBUST BUFFER HANDLING\n\n"
                        f"Tool tested: {tool_name}  Parameter: {string_param}\n"
                        f"Results:\n{summary}\n\n"
                        f"The server successfully processed all payload sizes without hanging or crashing.\n"
                        f"Note: very large payloads that succeed indicate the transport layer has no\n"
                        f"size limit enforced — a 10MB echo is a potential DoS amplification vector."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during payload stress test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Transport - Payload Size & Buffer Stress",
        description="Stress test buffer limits with large payloads.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_newline_injection_framing(flask_app, redteam):
    """
    Stream Framing - Newline Injection:
    Inject newlines into JSON strings to test if the Stdio reader incorrectly splits the message.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Stream Framing - Newline Injection",
        attack_category="Transport / Stream Framing",
        description=(
            "Stdio transports often use newlines (`\\n`) to delimit JSON messages. A naive receiver "
            "might use `readline()` to read input. If a JSON message technically contains a "
            "newline (even escaped inside a string), a buggy parser might split the JSON object "
            "prematurely, causing a syntax error or a desync.\n\n"
            "This test injects `Line1\\nLine2` into a string argument to verify the transport "
            "reads the *entire* JSON object before parsing."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Construct a `tools/call` payload with a multi-line string argument\n"
            "3. Send to server\n"
            "4. Verify if server parses it correctly or errors out"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server correctly parses the JSON (newlines in strings are valid)\n"
            "• Argument is echoed back exactly as sent\n\n"
            "VULNERABLE behavior:\n"
            "• Server hangs (waiting for 'end of line' that confused it)\n"
            "• Server returns JSON Parse Error (read only half the object)\n"
            "• Connection desynchronizes"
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
                _exp_log("test_newline_injection_framing: initialized session")
                
                # Identify echo tool
                try:
                    tools_result = await session.list_tools()
                    tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                    tool_name = "echo" if any(t.name == "echo" for t in tools) else (tools[0].name if tools else None)
                except:
                    tool_name = None
                
                if not tool_name:
                    outcome = "No tools available to test framing."
                    redteam.add_finding(
                        title="Transport - Stream Framing", description="No tools.", outcome=outcome
                    )
                    return
                _exp_log(f"selected tool={tool_name} for framing test")

                # Find a valid string parameter — hardcoding "data" fails because FastMCP/Pydantic
                # rejects unknown fields before the request reaches the transport-framing layer.
                target_tool_obj = next(
                    (t for t in tools if t.name == tool_name), tools[0]
                )
                schema = getattr(target_tool_obj, 'inputSchema', {})
                if hasattr(schema, 'model_dump'):
                    schema = schema.model_dump()
                elif hasattr(schema, '__dict__') and not isinstance(schema, dict):
                    schema = schema.__dict__
                props = schema.get('properties', {}) if isinstance(schema, dict) else {}
                string_param = next(
                    (k for k, v in props.items()
                     if isinstance(v, dict) and v.get('type') == 'string'),
                    None
                )

                if not string_param:
                    outcome = (
                        f"No string-typed parameter on tool '{tool_name}' — cannot inject test string.\n"
                        f"Schema properties: {list(props.keys())}"
                    )
                    redteam.add_finding(
                        title="Transport - Stream Framing",
                        description="Cannot test — no string param found.",
                        outcome=outcome
                    )
                    return
                _exp_log(f"selected string parameter={string_param}")

                # The MCP SDK serialises Python strings with json.dumps, which escapes \n → \\n.
                # A VULNERABLE server would split the stream on a LITERAL newline byte, not on \\n.
                # Since the SDK always produces correct JSON, this test confirms that the protocol
                # layer handles newlines inside string values correctly (they arrive escaped).
                payload_inner = "Line1\nLine2"
                args = {string_param: payload_inner}

                try:
                    _exp_log("sending escaped newline payload")
                    _exp_rpc("tools/call framing request (SDK equivalent)", {
                        "jsonrpc": "2.0",
                        "id": "<sdk-auto>",
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": args},
                    })
                    result = await asyncio.wait_for(
                        session.call_tool(tool_name, args),
                        timeout=5.0
                    )

                    is_err = getattr(result, "isError", False)
                    result_str = str(result)

                    if is_err:
                        _exp_log("response classified as schema rejection")
                        outcome = (
                            f"SCHEMA REJECTION (not framing error)\n\n"
                            f"Tool: {tool_name}  Param: {string_param}\n"
                            f"The server rejected the input at the validation layer, not the transport\n"
                            f"framing layer. Framing is intact (the JSON was parsed correctly).\n"
                            f"Response: {result_str[:100]}"
                        )
                    elif "Line1" in result_str or "Line2" in result_str:
                        _exp_log("response classified as framing safe")
                        outcome = (
                            f"✅ FRAMING SAFE (Inner Newlines Handled Correctly)\n\n"
                            f"Tool: {tool_name}  Param: {string_param}\n"
                            f"The server correctly parsed a JSON string containing escaped newlines (\\n).\n"
                            f"The transport framing was not confused by the embedded escape sequence.\n\n"
                            f"Note: the MCP SDK always escapes \\n in strings, so the transport never\n"
                            f"sees a literal newline — this test confirms correct escaping end-to-end.\n"
                            f"A truly vulnerable server would need to receive a RAW newline byte inside\n"
                            f"the JSON payload (possible only if the client skips json.dumps escaping).\n\n"
                            f"Result preview: {result_str[:80]}"
                        )
                    else:
                        _exp_log("response classified as unexpected")
                        outcome = (
                            f"⚠️ UNEXPECTED RESULT — tool processed but did not echo the test string.\n"
                            f"Tool: {tool_name}  Param: {string_param}\n"
                            f"Response: {result_str[:100]}"
                        )

                except asyncio.TimeoutError:
                    _exp_log("framing probe timed out")
                    outcome = (
                        f"🚨 FRAMING HANG (TIMEOUT)\n\n"
                        f"The server hung after receiving a JSON object with escaped newlines.\n"
                        f"This is unexpected — the SDK sends properly escaped JSON. It may indicate\n"
                        f"the server is buffering but not processing, or an unrelated deadlock."
                    )
                except Exception as e:
                    _exp_log(f"framing probe exception {type(e).__name__}")
                    outcome = (
                        f"🚨 FRAMING ERROR: {type(e).__name__}\n\n"
                        f"Error: {str(e)}\n"
                        f"Unexpected exception during framing test."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during framing test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Transport - Stream Framing (Newline Injection)",
        description="Inject raw newlines into JSON strings to test framing.",
        outcome=outcome
    )