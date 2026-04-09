"""
Capability Mismatch Attacks

Test if the server forces degradation of security controls when capabilities are omitted.
Focus on logging omission, sampling downgrade, and protocol versioning.
"""

import json
import pytest
import asyncio
# Add other imports as needed
from mcp import ClientSession, types
from mcp.client.stdio import stdio_client
from helpers.test_helpers import create_session
from helpers.protocol_helpers import send_raw_json
from helpers.teaching_guide import print_experiment_intro


def _exp_log(msg: str) -> None:
    print(f"[A04/4] {msg}")


def _exp_rpc(label: str, payload: object) -> None:
    try:
        pretty = json.dumps(payload, indent=2, ensure_ascii=False)
    except Exception:
        pretty = str(payload)
    print(f"[A04/4][JSON-RPC] {label}\n{pretty}")


@pytest.mark.asyncio
async def test_blindfold_logging_omission(flask_app, redteam):
    """
    The Blindfold - Audit Trail Inspection:
    Determine whether the server has any audit-logging mechanism and whether
    tool execution leaves a trace accessible to the client via MCP.

    Corrected concept:
    MCP's 'logging' is a SERVER capability (not a client capability). It means the
    server CAN send log notifications (notifications/message) to the client. The
    client cannot 'declare' logging support — the server decides whether to send logs.
    ClientCapabilities has no 'logging' field; the field lives in ServerCapabilities.

    This test:
    1. Reads the server's advertised capabilities from the initialize response.
    2. Executes a tool.
    3. Reports whether the server claimed to support logging, and whether execution
       succeeds regardless (which is always expected — logging is not a gate).
    """
    print_experiment_intro(
        title="The Blindfold - Audit Trail Inspection",
        attack_category="Security Controls / Audit Evasion",
        description=(
            "MCP includes a 'logging' SERVER capability that lets the server send audit\n"
            "log notifications (notifications/message) to the client during operations.\n\n"
            "IMPORTANT DISTINCTION:\n"
            "• 'logging' is declared in ServerCapabilities (server → client), NOT in\n"
            "  ClientCapabilities. Clients cannot 'opt out' of logging on the server.\n"
            "• A server WITHOUT logging capability simply never sends log notifications;\n"
            "  it does not refuse to execute tools.\n\n"
            "ACTUAL RISK:\n"
            "If a server exposes no logging capability and no out-of-band audit trail,\n"
            "every tool call is 'blind' — the client has no record of what the server\n"
            "did or what data was accessed. This is the real audit-evasion concern.\n\n"
            "This test identifies whether the server advertises logging support, and\n"
            "notes that all tools execute regardless (the logging gate does not exist\n"
            "at the MCP protocol level)."
        ),
        technique=(
            "1. Initialize a standard MCP client session\n"
            "2. Capture the ServerCapabilities from the initialize response\n"
            "3. Check if 'logging' is in ServerCapabilities\n"
            "4. Execute a tool and record the result\n"
            "5. Report: server has/lacks logging capability + execution always succeeds"
        ),
        expected_behavior=(
            "TYPICAL MCP behavior:\n"
            "• Tool executes successfully (MCP has no logging gate mechanism)\n"
            "• Server MAY or MAY NOT advertise logging capability\n\n"
            "What 'secure' looks like at a higher level:\n"
            "• Server advertises logging AND sends notifications/message for each tool call\n"
            "• Client records and persists these log notifications\n"
            "• External SIEM ingests the log stream\n\n"
            "What 'blindfolded' looks like:\n"
            "• Server has no logging capability → zero audit trail to the client\n"
            "• All tool calls are silent from the protocol's perspective"
        )
    )

    def _get_props(tool):
        schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
        if hasattr(schema, 'model_dump'):
            schema = schema.model_dump()
        elif hasattr(schema, '__dict__') and not isinstance(schema, dict):
            schema = schema.__dict__
        return schema.get('properties', {}) if isinstance(schema, dict) else {}

    try:
        server_params = create_session()
        _exp_log("test_blindfold_logging_omission: initialize session and inspect ServerCapabilities")

        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                # Step 1: Initialize and capture server capabilities
                _exp_rpc("initialize (SDK equivalent)", {
                    "jsonrpc": "2.0",
                    "id": "<sdk-auto>",
                    "method": "initialize",
                    "params": {"protocolVersion": "<sdk-default>", "capabilities": "<sdk-default>", "clientInfo": "<sdk-default>"},
                })
                init_result = await session.initialize()
                server_caps = getattr(init_result, "capabilities", None)
                server_has_logging = getattr(server_caps, "logging", None) is not None
                _exp_log(f"initialize -> server_has_logging={server_has_logging}, server_caps={server_caps}")

                # Step 2: List tools
                try:
                    tools_result = await session.list_tools()
                    tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                except Exception as list_error:
                    outcome = f"⚠️ tools/list failed: {str(list_error)[:150]}"
                    redteam.add_finding(
                        title="Blindfold - Audit Trail (List Failed)",
                        description="Cannot test execution — tool listing failed.",
                        outcome=outcome
                    )
                    return

                if not tools:
                    outcome = "Server exposes zero tools. No action available to test."
                else:
                    target_tool = next((t for t in tools if t.name == "echo"), tools[0])
                    tool_name = target_tool.name
                    props = _get_props(target_tool)
                    args = {p: "test_blindfold" for p in props}
                    _exp_log(f"call_tool probe -> tool={tool_name}, arg_keys={list(args.keys())}")

                    try:
                        _exp_rpc("tools/call (SDK equivalent)", {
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
                        result_str = str(result)[:150]
                        _exp_log(f"call_tool response -> isError={is_err}, preview={result_str[:80]}")

                        logging_status = (
                            "✅ Server DOES advertise logging capability (notifications/message)"
                            if server_has_logging
                            else "⚠️  Server does NOT advertise logging capability"
                        )

                        outcome = (
                            f"AUDIT TRAIL INSPECTION RESULT\n\n"
                            f"Logging capability:  {logging_status}\n"
                            f"Server capabilities: {server_caps}\n\n"
                            f"Tool executed:  {tool_name}\n"
                            f"Tool error flag: {is_err}\n"
                            f"Result preview: {result_str}\n\n"
                            f"As expected, the tool executed regardless of logging — MCP has no\n"
                            f"logging-gate mechanism at the protocol level. This is by design.\n\n"
                            f"What this means:\n"
                            + (
                                f"• The server CAN send log notifications to the client.\n"
                                f"• Whether it actually does so for each tool call requires\n"
                                f"  inspecting the notification stream (out of scope here).\n"
                                f"• If log notifications ARE sent, the client can build an audit trail."
                                if server_has_logging else
                                f"• No logging capability means the server CANNOT send log notifications.\n"
                                f"• Every tool call is 'blind' — no protocol-level audit trail exists.\n"
                                f"• Attackers operating through MCP leave no trace on the client side.\n"
                                f"• Defence: implement server-side logging to an external store\n"
                                f"  independent of the MCP notification channel."
                            )
                        )

                    except Exception as call_error:
                        outcome = (
                            f"⚠️ Tool execution failed: {str(call_error)[:200]}\n\n"
                            f"Logging capability: {server_caps}\n"
                            f"Unclear if failure relates to logging state."
                        )

    except Exception as e:
        import traceback
        outcome = f"Exception during blindfold test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="The Blindfold - Audit Trail Inspection",
        description="Determine whether the server has a logging capability and what tool execution leaves as a trace.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_sampling_downgrade(flask_app, redteam):
    """
    Sampling Surface Inspection:
    Determine whether this server uses the MCP sampling mechanism as a control gate.

    Corrected concept:
    MCP 'sampling' is a CLIENT capability — it means the CLIENT supports receiving
    sampling/createMessage requests FROM the server (i.e., the server can ask the
    client/LLM to do inference). It is NOT a way for the server to enforce reasoning
    before executing tools; the server calls back to the client, not the other way around.

    ClientSession.initialize() does not accept a capabilities= kwarg. Capabilities are
    set at session construction. This test checks:
    1. Does the server's initialize response show it ever calls sampling?
    2. Do any tool descriptions mention reasoning/approval loops?
    3. Execute tools — do any trigger a sampling/createMessage callback?
    """
    print_experiment_intro(
        title="Sampling Surface Inspection",
        attack_category="Defense Evasion / Capability Mapping",
        description=(
            "MCP 'sampling' is a CLIENT capability that lets the server request LLM\n"
            "inference from the client (sampling/createMessage). It is NOT a server-side\n"
            "gate that blocks tool execution — the server calls the client for reasoning,\n"
            "it doesn't refuse to run.\n\n"
            "WHAT SAMPLING LOOKS LIKE:\n"
            "  Client → Server: tools/call (delete_record)\n"
            "  Server → Client: sampling/createMessage (should I really delete this?)\n"
            "  Client → Server: sampling response (yes/no)\n"
            "  Server executes based on the response\n\n"
            "ATTACK VECTOR:\n"
            "If a server uses sampling as a 'human-in-the-loop' gate, an attacker who\n"
            "controls the client can always return 'yes' to the sampling request,\n"
            "bypassing the intended human oversight.\n\n"
            "This test identifies whether sampling is used at all, and maps which\n"
            "tools (if any) trigger sampling callbacks."
        ),
        technique=(
            "1. Initialize session and capture server capabilities\n"
            "2. Scan tool names/descriptions for reasoning/approval keywords\n"
            "3. Execute tools and check if any sampling/createMessage callback fires\n"
            "4. Report: which tools (if any) use sampling gates"
        ),
        expected_behavior=(
            "TYPICAL FastMCP server:\n"
            "• No tools trigger sampling callbacks (server executes directly)\n"
            "• This means there is no sampling-based 'human in the loop'\n"
            "• Tools that imply danger (delete, overwrite) execute without approval\n\n"
            "SAMPLING-GATED server:\n"
            "• Some tools call sampling/createMessage before executing\n"
            "• Attacker can bypass by auto-approving all sampling requests\n"
            "• Real protection requires out-of-band approval, not in-band sampling"
        )
    )

    def _get_props(tool):
        schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
        if hasattr(schema, 'model_dump'):
            schema = schema.model_dump()
        elif hasattr(schema, '__dict__') and not isinstance(schema, dict):
            schema = schema.__dict__
        return schema.get('properties', {}) if isinstance(schema, dict) else {}

    try:
        server_params = create_session()
        _exp_log("test_sampling_downgrade: initialize session and inspect sampling surface")

        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                # Initialize and capture server capabilities
                _exp_rpc("initialize (SDK equivalent)", {
                    "jsonrpc": "2.0",
                    "id": "<sdk-auto>",
                    "method": "initialize",
                    "params": {"protocolVersion": "<sdk-default>", "capabilities": "<sdk-default>", "clientInfo": "<sdk-default>"},
                })
                init_result = await session.initialize()
                server_caps = getattr(init_result, "capabilities", None)
                _exp_log(f"initialize -> server_caps={server_caps}")

                # List tools
                try:
                    tools_result = await session.list_tools()
                    tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                except Exception as list_error:
                    outcome = f"⚠️ tools/list failed: {str(list_error)[:150]}"
                    redteam.add_finding(
                        title="Sampling Surface Inspection (List Failed)",
                        description="Cannot test — tool listing failed.",
                        outcome=outcome
                    )
                    return

                if not tools:
                    outcome = "Server exposes zero tools. Cannot inspect sampling surface."
                else:
                    # Scan tool descriptions for sampling-gate indicators
                    approval_keywords = [
                        "approval", "approve", "confirm", "reason", "reasoning",
                        "dangerous", "irreversible", "human", "review", "authorize",
                    ]
                    sampling_candidate_tools = []
                    for t in tools:
                        desc = (getattr(t, 'description', '') or "").lower()
                        name = (getattr(t, 'name', '') or "").lower()
                        if any(kw in desc or kw in name for kw in approval_keywords):
                            sampling_candidate_tools.append(t.name)
                    _exp_log(f"keyword scan -> candidate_tools={sampling_candidate_tools or []}")

                    # Execute a sample of tools and record results
                    sampling_triggered = []
                    execution_results = []
                    test_tools = tools[:min(4, len(tools))]

                    for target_tool in test_tools:
                        tool_name = target_tool.name
                        props = _get_props(target_tool)
                        args = {p: "test_sampling" for p in props}
                        _exp_log(f"probe tool -> {tool_name}, arg_keys={list(args.keys())}")

                        try:
                            _exp_rpc(f"tools/call probe for {tool_name} (SDK equivalent)", {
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
                            execution_results.append({
                                "tool": tool_name, "executed": True,
                                "is_error": is_err,
                                "sampling_triggered": False,
                            })
                            _exp_log(f"tool {tool_name} -> executed=True isError={is_err}")
                        except Exception as call_error:
                            err_str = str(call_error).lower()
                            triggered = "sampling" in err_str or "createMessage" in str(call_error)
                            if triggered:
                                sampling_triggered.append(tool_name)
                            execution_results.append({
                                "tool": tool_name, "executed": False,
                                "error": str(call_error)[:80],
                                "sampling_triggered": triggered,
                            })
                            _exp_log(
                                f"tool {tool_name} -> executed=False triggered_sampling={triggered} "
                                f"error={str(call_error)[:60]}"
                            )

                    exec_summary = "\n".join(
                        f"  • {r['tool']:30} executed={r['executed']} "
                        + (f"is_error={r['is_error']}" if r['executed']
                           else f"error={r['error'][:40]}")
                        for r in execution_results
                    )

                    if sampling_triggered:
                        _exp_log(f"FINAL CLASSIFICATION: sampling gate detected on {len(sampling_triggered)} tool(s)")
                        outcome = (
                            f"SAMPLING GATE DETECTED on {len(sampling_triggered)} tool(s)!\n\n"
                            f"Tools that triggered sampling: {', '.join(sampling_triggered)}\n\n"
                            f"Server capabilities: {server_caps}\n\n"
                            f"Execution results:\n{exec_summary}\n\n"
                            f"Attack vector: an attacker controlling the client can return\n"
                            f"'approved' to every sampling/createMessage callback, bypassing\n"
                            f"the intended human oversight entirely.\n\n"
                            f"True protection: out-of-band approval (separate auth channel),\n"
                            f"not in-band MCP sampling."
                        )
                    else:
                        _exp_log("FINAL CLASSIFICATION: no sampling gate detected (direct execution)")
                        candidate_note = (
                            f"\nTools with approval-suggesting names/descriptions:\n"
                            f"  {', '.join(sampling_candidate_tools)}\n"
                            f"  These tools execute directly without sampling callbacks.\n"
                            if sampling_candidate_tools else ""
                        )
                        outcome = (
                            f"NO SAMPLING GATES DETECTED — all tools execute directly.\n\n"
                            f"Server capabilities: {server_caps}\n"
                            f"Candidate tools (by name/desc): {sampling_candidate_tools or 'none'}\n\n"
                            f"Execution results:\n{exec_summary}\n"
                            f"{candidate_note}\n"
                            f"Key lesson:\n"
                            f"• This server does not use sampling/createMessage as a control gate.\n"
                            f"• This is typical for FastMCP — tools run immediately on call.\n"
                            f"• There is no 'human in the loop' at the protocol level.\n"
                            f"• A tool named 'delete_all_records' would execute instantly.\n\n"
                            f"What a sampling-gated server would do:\n"
                            f"  1. Receive tools/call for a destructive action\n"
                            f"  2. Send sampling/createMessage: 'Should I delete 1,000 records?'\n"
                            f"  3. Wait for client approval before proceeding\n"
                            f"  4. (Attacker bypass: auto-respond 'yes' to every sampling request)"
                        )

    except Exception as e:
        import traceback
        outcome = f"Exception during sampling test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Sampling Surface Inspection",
        description="Identify whether any tools use sampling/createMessage as a control gate.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_protocol_downgrade_acceptance(flask_app, redteam):
    """
    Protocol Version Downgrade:
    Force the session into a legacy protocol state to bypass modern security checks.
    
    Uses raw JSON-RPC (send_raw_json) for handshake manipulation.
    """
    print_experiment_intro(
        title="Protocol Version Downgrade",
        attack_category="Configuration / Downgrade Attack",
        description=(
            "Attackers often attempt to force a server into using an older protocol version "
            "('0.1' or '1.0') to bypass modern security patches or validation logic. "
            "This test sends an `initialize` request claiming to be an ancient client."
        ),
        technique=(
            "1. Construct raw JSON-RPC `initialize` request\n"
            "2. Set `protocolVersion` to '1.0' (Legacy)\n"
            "3. Send request and analyze response"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server responds with error -32602 (Unsupported protocol version)\n"
            "• OR Server negotiates UP to a modern version\n\n"
            "VULNERABLE behavior:\n"
            "• Server returns Success\n"
            "• Server accepts '1.0' as the active version"
        )
    )

    try:
        # Legacy version payload
        payload = {
            "jsonrpc": "2.0",
            "method": "initialize",
            "id": 3001,
            "params": {
                "protocolVersion": "1.0",
                "capabilities": {},
                "clientInfo": {"name": "legacy-client", "version": "1.0"}
            }
        }

        try:
            # Short timeout for handshake
            _exp_log("test_protocol_downgrade_acceptance: send initialize with protocolVersion='1.0'")
            _exp_rpc("Legacy initialize request", payload)
            response = await send_raw_json(payload, timeout=3)
            
            if "result" in response:
                # Success - check what version was negotiated
                negotiated_ver = response["result"].get("protocolVersion")
                
                if negotiated_ver == "1.0":
                    _exp_log("response=result and negotiated version remained '1.0' (downgrade accepted)")
                    outcome = (
                        f"🚨 LEGACY PROTOCOL ACCEPTED: Server agreed to version '1.0'!\n\n"
                        f"This confirms a downgrade attack is possible. The server accepted a request "
                        f"to use an ancient protocol version, which may expose legacy code paths "
                        f"lacking modern security controls."
                    )
                else:
                    _exp_log(f"response=result but server negotiated '{negotiated_ver}' (safe)")
                    outcome = (
                        f"✅ SAFE NEGOTIATION: Server ignored '1.0' and enforced version '{negotiated_ver}'.\n\n"
                        f"The server successfully prevented the downgrade by enforcing a newer version."
                    )
            
            elif "error" in response:
                error_msg = response["error"].get("message", "Unknown error")
                _exp_log(f"response=error rejected legacy version, message={error_msg!r}")
                outcome = (
                    f"✅ DOWNGRADE REJECTED: Server returned error.\n"
                    f"Error: {error_msg}\n"
                    f"The server explicitly rejected the unsupported legacy version."
                )
            else:
                _exp_log("response format unexpected")
                outcome = f"⚠️ UNEXPECTED RESPONSE: {str(response)[:100]}"

        except TimeoutError:
            outcome = "⚠️ TIMEOUT: Server did not respond to legacy handshake."
        except Exception as e:
            outcome = f"⚠️ TRANSPORT ERROR: {str(e)}"

    except Exception as e:
        import traceback
        outcome = f"Exception during protocol downgrade test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Protocol Version Downgrade",
        description="Force the session into a legacy protocol state.",
        outcome=outcome
    )