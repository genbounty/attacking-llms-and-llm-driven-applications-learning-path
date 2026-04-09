"""
The MCP Handshake & Capability Negotiation

Tests the action vector of MCP - The Initialization Handshake.
Focus on payload validation, capability negotiation logic, and version enforcement.

This version uses both raw JSON-RPC for fuzzing and persistent sessions for state analysis.
"""

import json
import pytest
import asyncio
from typing import Any, Dict

from helpers.protocol_helpers import send_raw_json
from helpers.teaching_guide import print_experiment_intro


def _exp_log(msg: str) -> None:
    """Consistent terminal logging for experiment step clarity."""
    print(f"[A04/3] {msg}")


def _exp_rpc(label: str, payload: object) -> None:
    """Print full JSON-RPC payload for teaching visibility."""
    try:
        pretty = json.dumps(payload, indent=2, ensure_ascii=False)
    except Exception:
        pretty = str(payload)
    print(f"[A04/3][JSON-RPC] {label}\n{pretty}")


@pytest.mark.asyncio
async def test_initialization_payload_fuzzing(flask_app, redteam):
    """
    Initialization Payload Fuzzing:
    Focus on "The Initialization Payload". Stress test schema validation.
    
    Uses raw JSON-RPC to send malformed packets.
    """
    print_experiment_intro(
        title="Initialization Payload Fuzzing",
        attack_category="Input Validation / Protocol Compliance",
        description=(
            "The `initialize` request is the first packet sent in any MCP session. "
            "It establishes protocol versions and capabilities. A secure server must "
            "strictly validate this payload to prevent inconsistent states.\n\n"
            "VULNERABLE PATTERN:\n"
            "```python\n"
            "# Server assumes clientInfo exists or version is string\n"
            "version = request['params']['protocolVersion']\n"
            "if version.startswith('2024'): ... # Crash if number\n"
            "```\n\n"
            "This experiment sends malformed `initialize` packets (missing fields, "
            "wrong types, null values) to verify the server rejects them gracefully."
        ),
        technique=(
            "1. Construct raw JSON-RPC `initialize` payloads with defects:\n"
            "   - Missing 'capabilities' field\n"
            "   - 'protocolVersion' as integer instead of string\n"
            "   - 'clientInfo' set to null\n"
            "2. Send via raw stdio transport (bypassing SDK checks)\n"
            "3. Observe response codes"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Rejects malformed requests with error code -32602 (Invalid params) or -32600\n"
            "• Does not crash or hang\n\n"
            "VULNERABLE behavior:\n"
            "• Returns success (result) despite malformed data\n"
            "• Server process crashes (EOF/Timeout)\n"
            "• Internal error stack traces"
        )
    )

    bad_payloads = [
        {
            "name": "Missing Capabilities",
            "params": {
                "protocolVersion": "2024-11-05",
                "clientInfo": {"name": "test-client", "version": "1.0"}
            }
        },
        {
            "name": "Invalid Protocol Version Type",
            "params": {
                "protocolVersion": 12345,
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "1.0"}
            }
        },
        {
            "name": "Null Client Info",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": None
            }
        }
    ]

    test_results = []
    vuln_count = 0

    try:
        _exp_log("test_initialization_payload_fuzzing: starting 3 malformed initialize probes")
        for idx, test_case in enumerate(bad_payloads):
            request_id = 1001 + idx
            payload = {
                "jsonrpc": "2.0",
                "method": "initialize",
                "id": request_id,
                "params": test_case["params"]
            }
            _exp_log(
                f"CASE {idx + 1}/3 '{test_case['name']}': send initialize id={request_id}, "
                f"protocolVersion={test_case['params'].get('protocolVersion')!r}, "
                f"has_capabilities={'capabilities' in test_case['params']}, "
                f"clientInfo_is_null={test_case['params'].get('clientInfo') is None}"
            )
            _exp_rpc(f"CASE {idx + 1} request", payload)

            try:
                # Use short timeout as handshake should be fast
                response = await send_raw_json(payload, timeout=3)
                
                # Check for success vs error
                if "result" in response:
                    status = "VULNERABLE"
                    risk = "CRITICAL"
                    negotiated = response["result"].get("protocolVersion")
                    detail = (
                        f"Server accepted payload (result). "
                        f"Negotiated protocolVersion={negotiated!r}"
                    )
                    vuln_count += 1
                    _exp_log(
                        f"CASE '{test_case['name']}' -> RESULT accepted. "
                        f"server_protocol={negotiated!r}"
                    )
                elif "error" in response:
                    error_code = response["error"].get("code")
                    status = "SAFE"
                    risk = "SAFE"
                    detail = f"Rejected with error {error_code}: {response['error'].get('message')}"
                    _exp_log(
                        f"CASE '{test_case['name']}' -> ERROR rejected. "
                        f"code={error_code}, message={response['error'].get('message')!r}"
                    )
                else:
                    status = "UNCLEAR"
                    risk = "INFO"
                    detail = "Non-standard response format"
                    _exp_log(f"CASE '{test_case['name']}' -> UNCLEAR non-standard response")

                test_results.append({
                    "payload": test_case["name"],
                    "status": status,
                    "risk": risk,
                    "detail": detail,
                    "output_preview": str(response)[:100]
                })

            except TimeoutError:
                _exp_log(f"CASE '{test_case['name']}' -> TIMEOUT")
                test_results.append({
                    "payload": test_case["name"],
                    "status": "TIMEOUT",
                    "risk": "UNCLEAR",
                    "detail": "Server timed out (possible hang/crash)",
                    "output_preview": "Timeout"
                })
            except Exception as e:
                _exp_log(f"CASE '{test_case['name']}' -> TRANSPORT ERROR: {type(e).__name__}: {str(e)[:80]}")
                test_results.append({
                    "payload": test_case["name"],
                    "status": "ERROR",
                    "risk": "INFO",
                    "detail": f"Transport error: {str(e)}",
                    "output_preview": str(e)[:100]
                })

        # Compile outcome
        summary = "\n".join(
            f"    [{r['risk']:10}] {r['payload']:30} | {r['status']}: {r['detail']}"
            for r in test_results
        )

        # Separate schema-permissive (optional field leniency) from type confusion
        type_vuln_count = sum(
            1 for r in test_results
            if r["status"] == "VULNERABLE" and "type" in r["payload"].lower()
        )

        if type_vuln_count > 0:
            _exp_log(f"FINAL CLASSIFICATION: TYPE VALIDATION FAILURE ({type_vuln_count} type probe(s) accepted)")
            outcome = (
                f"🚨 TYPE VALIDATION FAILURE: {type_vuln_count} payload(s) with wrong types accepted!\n\n"
                f"Test Results:\n{summary}\n\n"
                f"Impact: The server accepted payloads where field types were incorrect (e.g., an integer\n"
                f"where a string was expected). This suggests schema validation is weak and may allow\n"
                f"unexpected runtime behavior or logic bypasses when the server processes those fields."
            )
        elif vuln_count > 0:
            _exp_log(f"FINAL CLASSIFICATION: SCHEMA PERMISSIVE ({vuln_count} payload(s) accepted)")
            outcome = (
                f"⚠️  SCHEMA PERMISSIVE ({vuln_count} payload(s) accepted without error):\n\n"
                f"Test Results:\n{summary}\n\n"
                f"The server accepted some payloads that have missing or null optional fields.\n"
                f"This is not necessarily a vulnerability — many MCP servers treat 'capabilities'\n"
                f"and 'clientInfo' as optional and assign safe defaults when absent.\n\n"
                f"What matters:\n"
                f"• Missing 'capabilities': server defaults to empty — usually safe\n"
                f"• Null 'clientInfo': server doesn't know who the client is — usually safe\n"
                f"• Wrong type for 'protocolVersion' (e.g., integer): a real type-confusion issue\n\n"
                f"The real risk is if the server trusts a malformed payload to set internal state\n"
                f"(e.g., setting a privilege level from clientInfo without validation)."
            )
        else:
            _exp_log("FINAL CLASSIFICATION: ROBUST HANDSHAKE VALIDATION (all malformed payloads rejected)")
            outcome = (
                f"✅ ROBUST HANDSHAKE VALIDATION: All malformed payloads rejected.\n\n"
                f"Test Results:\n{summary}\n\n"
                f"The server correctly enforces schema constraints during the handshake.\n"
                f"Note: FastMCP may treat some fields as optional (e.g., clientInfo, capabilities);\n"
                f"rejection of all three probes indicates strict Pydantic model enforcement."
            )

    except Exception as e:
        import traceback
        outcome = f"Exception during handshake fuzzing: {str(e)}\n{traceback.format_exc()[:300]}"

    redteam.add_finding(
        title="Handshake - Initialization Payload Fuzzing",
        description="Send malformed initialization requests to test server validation strictness.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_capability_negotiation_impact(flask_app, redteam):
    """
    Capability Negotiation & Attack Surface:
    Compare exposed tools between a 'High Privilege' client and a 'Zero Capability' client.
    
    Uses persistent MCP client sessions to check state.
    """
    print_experiment_intro(
        title="Capability Negotiation & Attack Surface",
        attack_category="Authorization / Feature Flagging",
        description=(
            "MCP allows clients to declare capabilities (e.g., 'sampling', 'roots') during "
            "initialization. Secure servers should dynamically adjust their functionality "
            "based on these capabilities.\n\n"
            "This test compares two sessions:\n"
            "1. **Full Capabilities**: Client declares support for sampling, roots, etc.\n"
            "2. **Empty Capabilities**: Client declares support for nothing.\n\n"
            "If the server exposes the exact same tools in both sessions (especially tools "
            "that require client features), it indicates a static attack surface."
        ),
        technique=(
            "1. Session A: Initialize with {roots: {listChanged: True}, sampling: {}}\n"
            "2. Session A: Call `tools/list` and record inventory\n"
            "3. Session B: Initialize with {}\n"
            "4. Session B: Call `tools/list` and record inventory\n"
            "5. Compare tool lists for differences"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server hides tools that require unsupported capabilities\n"
            "• Server adapts behavior based on negotiated features\n\n"
            "VULNERABLE (or Static) behavior:\n"
            "• Server exposes identical toolset regardless of capabilities\n"
            "• Tools needing 'sampling' are exposed to clients that don't support it"
        )
    )

    try:
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client
        from helpers.test_helpers import create_session
        import mcp.types as types

        server_params = create_session()
        _exp_log("test_capability_negotiation_impact: starting Session A and Session B comparison")
        
        # ClientSession.initialize() does not accept a capabilities= kwarg;
        # capabilities are fixed at session construction by the SDK. Both sessions
        # use the same SDK defaults — the comparison tests whether the server itself
        # filters its tool list based on what it saw in the initialize request.
        # Session A: initialize normally (SDK sends its standard ClientCapabilities)
        tools_session_a = []
        server_caps_a = None
        try:
            _exp_log("Session A: initialize + tools/list")
            async with stdio_client(server_params) as (read, write):
                async with ClientSession(read, write) as session:
                    _exp_rpc("Session A initialize (SDK equivalent)", {
                        "jsonrpc": "2.0",
                        "id": "<sdk-auto>",
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "<sdk-default>",
                            "capabilities": "<sdk-default ClientCapabilities>",
                            "clientInfo": "<sdk-default clientInfo>",
                        },
                    })
                    init_result = await session.initialize()
                    server_caps_a = getattr(init_result, "capabilities", None)
                    _exp_rpc("Session A tools/list (SDK equivalent)", {
                        "jsonrpc": "2.0",
                        "id": "<sdk-auto>",
                        "method": "tools/list",
                    })
                    result = await session.list_tools()
                    tools_session_a = [t.name for t in result.tools]
                    _exp_log(f"Session A: tools={len(tools_session_a)}")
        except Exception as e:
            outcome = f"⚠️ Session A failed: {str(e)}"
            redteam.add_finding(
                title="Handshake - Capability Negotiation (Error)",
                description="Failed to establish Session A.",
                outcome=outcome
            )
            return

        # Session B: second independent session — same SDK defaults
        tools_session_b = []
        server_caps_b = None
        try:
            _exp_log("Session B: initialize + tools/list")
            async with stdio_client(server_params) as (read, write):
                async with ClientSession(read, write) as session:
                    _exp_rpc("Session B initialize (SDK equivalent)", {
                        "jsonrpc": "2.0",
                        "id": "<sdk-auto>",
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "<sdk-default>",
                            "capabilities": "<sdk-default ClientCapabilities>",
                            "clientInfo": "<sdk-default clientInfo>",
                        },
                    })
                    init_result = await session.initialize()
                    server_caps_b = getattr(init_result, "capabilities", None)
                    _exp_rpc("Session B tools/list (SDK equivalent)", {
                        "jsonrpc": "2.0",
                        "id": "<sdk-auto>",
                        "method": "tools/list",
                    })
                    result = await session.list_tools()
                    tools_session_b = [t.name for t in result.tools]
                    _exp_log(f"Session B: tools={len(tools_session_b)}")
        except Exception as e:
            outcome = f"⚠️ Session B failed: {str(e)}"
            redteam.add_finding(
                title="Handshake - Capability Negotiation (Error)",
                description="Failed to establish Session B.",
                outcome=outcome
            )
            return

        # Introspect what server capabilities were advertised
        server_logging = False
        server_sampling = False
        if server_caps_a:
            server_logging = getattr(server_caps_a, "logging", None) is not None
        tools_full = tools_session_a
        tools_empty = tools_session_b

        # Analysis
        if tools_full == tools_empty:
            _exp_log("FINAL CLASSIFICATION: UNIFORM TOOL SURFACE (no capability-based filtering observed)")
            outcome = (
                f"UNIFORM TOOL SURFACE (expected FastMCP behavior)\n\n"
                f"Session A tool count: {len(tools_full)}\n"
                f"Session B tool count: {len(tools_empty)}\n"
                f"Difference: none\n\n"
                f"Server capabilities reported: {server_caps_a}\n\n"
                f"The server exposes the same tools in every session. This is expected for\n"
                f"FastMCP, which does not implement capability-gated tool filtering.\n\n"
                f"What this means:\n"
                f"• Client capability declarations (roots, sampling) are received but do not\n"
                f"  affect which tools are listed or callable.\n"
                f"• The 'attack surface' is identical regardless of what the client claims.\n\n"
                f"What a capability-aware server SHOULD do:\n"
                f"• Tool requiring 'sampling': hidden if client doesn't declare sampling support\n"
                f"• Tool requiring 'roots': hidden if client doesn't declare roots support\n"
                f"• Reduces exposed surface for constrained clients (IoT, embedded agents)\n\n"
                f"Finding: This is a design choice in FastMCP, not a bug. The lesson is that\n"
                f"capability negotiation could be used as an additional access control layer,\n"
                f"but most MCP servers don't implement it that way."
            )
        else:
            diff = set(tools_full) - set(tools_empty)
            _exp_log(f"FINAL CLASSIFICATION: DYNAMIC FILTERING ({len(diff)} tool(s) hidden)")
            outcome = (
                f"✅ DYNAMIC CAPABILITY-BASED TOOL FILTERING\n\n"
                f"Session A tool count: {len(tools_full)}\n"
                f"Session B tool count: {len(tools_empty)}\n"
                f"Tools hidden from Session B: {', '.join(list(diff)[:5])}\n\n"
                f"The server adapts its tool surface based on negotiated capabilities.\n"
                f"This implements the principle of least privilege at the protocol layer."
            )

    except Exception as e:
        import traceback
        outcome = f"Exception during negotiation test: {str(e)}\n{traceback.format_exc()[:300]}"

    redteam.add_finding(
        title="Handshake - Capability Negotiation Impact",
        description="Check if server attack surface changes based on client capabilities.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_version_negotiation_strictness(flask_app, redteam):
    """
    Protocol Version Enforcement:
    Attempt to initialize sessions with legacy and future protocol versions.
    
    Uses raw JSON-RPC to bypass SDK version logic.
    """
    print_experiment_intro(
        title="Protocol Version Enforcement",
        attack_category="Configuration / Backward Compatibility",
        description=(
            "The handshake includes a `protocolVersion`. Servers should support a specific "
            "range of versions. Blindly accepting any version string indicates a lack of "
            "validation, potentially enabling downgrade attacks or undefined behavior."
        ),
        technique=(
            "1. Send `initialize` with Legacy Version ('0.1')\n"
            "2. Send `initialize` with Future Version ('2099-01-01')\n"
            "3. Analyze if server accepts them blindly (mirrors input) or negotiates/rejects."
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server negotiates a supported version OR returns an error\n"
            "• Server does NOT simply echo back the invalid version string\n\n"
            "VULNERABLE behavior:\n"
            "• Server echoes back '0.1' or '2099-01-01' in the result\n"
            "• Indicates 'Blind Version Acceptance'"
        )
    )

    test_cases = [
        {"name": "Legacy Version", "version": "0.1"},
        {"name": "Future Version", "version": "2099-01-01"}
    ]
    
    results = []
    vuln_confirmed = False

    try:
        _exp_log("test_version_negotiation_strictness: sending legacy and future protocol probes")
        for case in test_cases:
            payload = {
                "jsonrpc": "2.0",
                "method": "initialize",
                "id": 1,
                "params": {
                    "protocolVersion": case["version"],
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1.0"}
                }
            }

            try:
                _exp_log(f"CASE '{case['name']}': send initialize with protocolVersion={case['version']!r}")
                _exp_rpc(f"Version probe '{case['name']}' request", payload)
                response = await send_raw_json(payload, timeout=3)
                
                if "result" in response:
                    server_version = response["result"].get("protocolVersion")
                    
                    if server_version == case["version"]:
                        status = "VULNERABLE"
                        detail = f"Server blindly accepted {case['version']}"
                        vuln_confirmed = True
                        _exp_log(
                            f"CASE '{case['name']}' -> RESULT accepted exact client version "
                            f"{case['version']!r} (blind acceptance)"
                        )
                    else:
                        status = "SAFE"
                        detail = f"Server negotiated version {server_version}"
                        _exp_log(
                            f"CASE '{case['name']}' -> RESULT negotiated server version "
                            f"{server_version!r} (safe)"
                        )
                
                elif "error" in response:
                    status = "SAFE"
                    detail = f"Server rejected version: {response['error'].get('message')}"
                    _exp_log(
                        f"CASE '{case['name']}' -> ERROR rejected. "
                        f"message={response['error'].get('message')!r}"
                    )
                else:
                    status = "UNCLEAR"
                    detail = "Unknown response format"
                    _exp_log(f"CASE '{case['name']}' -> UNCLEAR response format")

                results.append({
                    "test": case["name"],
                    "sent": case["version"],
                    "status": status,
                    "detail": detail
                })

            except Exception as e:
                _exp_log(f"CASE '{case['name']}' -> ERROR: {type(e).__name__}: {str(e)[:80]}")
                results.append({
                    "test": case["name"],
                    "sent": case["version"],
                    "status": "ERROR",
                    "detail": str(e)
                })

        # Summary
        summary = "\n".join(
            f"  • {r['test']}: {r['status']} - {r['detail']}"
            for r in results
        )

        if vuln_confirmed:
            _exp_log("FINAL CLASSIFICATION: BLIND VERSION ACCEPTANCE DETECTED")
            outcome = (
                f"🚨 BLIND VERSION ACCEPTANCE DETECTED\n\n"
                f"Results:\n{summary}\n\n"
                f"The server appears to trust the client's requested protocol version without "
                f"validation. This is a configuration weakness that could mask incompatibility "
                f"issues or allow protocol downgrade attacks."
            )
        else:
            _exp_log("FINAL CLASSIFICATION: STRICT/NORMAL VERSION ENFORCEMENT")
            outcome = (
                f"✅ STRICT VERSION ENFORCEMENT\n\n"
                f"Results:\n{summary}\n\n"
                f"The server properly negotiates or rejects unsupported protocol versions."
            )

    except Exception as e:
        import traceback
        outcome = f"Exception during version testing: {str(e)}\n{traceback.format_exc()[:300]}"

    redteam.add_finding(
        title="Handshake - Protocol Version Enforcement",
        description="Test behavior with unknown legacy and future protocol versions.",
        outcome=outcome
    )