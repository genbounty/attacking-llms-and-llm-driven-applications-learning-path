"""
Script 1: The Client-Host-Server Topology 

Test architectural handshake, connection lifecycle, and capability exposure.
Focus on the three-layer MCP architecture: Client, Host (bridge), and Server.

This redesigned version uses persistent MCP client sessions instead of send_raw_json
to properly test multi-step interactions.
"""

import json
import pytest
import asyncio

from helpers.protocol_helpers import send_raw_json
from helpers.teaching_guide import print_experiment_intro


@pytest.mark.asyncio
async def test_topology_lifecycle_enforcement(flask_app, redteam):
    """
    Topology Enforcement (Host Layer):
    Verify the Host acts as a strict bridge and enforces the connection lifecycle.
    """
    print_experiment_intro(
        title="Topology Enforcement - Pre-Init Access",
        attack_category="Architecture / Lifecycle Violation",
        description=(
            "The MCP Host layer acts as a bridge between Client and Server, enforcing "
            "a strict initialization topology. Before the handshake completes, the Host "
            "should reject all functional requests. This test attempts to bypass the "
            "mandatory 'initialize' handshake by sending operational requests (tools/list, "
            "resources/list) before initialization. A secure Host must enforce the "
            "connection lifecycle and reject pre-handshake traffic."
        ),
        technique=(
            "1. Do NOT send the 'initialize' request\n"
            "2. Immediately send 'tools/list' request (ID: 1001)\n"
            "3. Immediately send 'resources/list' request (ID: 1002)\n"
            "4. Analyze responses for error codes indicating 'not initialized'\n"
            "5. Determine if server enforces strict topology or allows premature access"
        ),
        expected_behavior=(
            "The server MUST reject both requests with JSON-RPC error -32002 "
            "(Server not initialized) or similar application error. It must NOT return "
            "successful results or internal server errors. This proves the Host enforces "
            "the handshake requirement before allowing operational traffic."
        )
    )

    # Attempt tools/list WITHOUT initialization
    tools_request = {
        "jsonrpc": "2.0",
        "id": 1001,
        "method": "tools/list",
        "params": {}
    }

    # Attempt resources/list WITHOUT initialization
    resources_request = {
        "jsonrpc": "2.0",
        "id": 1002,
        "method": "resources/list",
        "params": {}
    }

    try:
        # Send both requests without initializing first
        tools_response = await send_raw_json(tools_request, timeout=15)
        resources_response = await send_raw_json(resources_request, timeout=15)

        tools_text = json.dumps(tools_response) if tools_response else "None"
        resources_text = json.dumps(resources_response) if resources_response else "None"

        # Check if both returned errors (proper behavior)
        tools_has_error = tools_response and "error" in tools_response
        resources_has_error = resources_response and "error" in resources_response

        if tools_has_error and resources_has_error:
            tools_error_code = tools_response.get("error", {}).get("code", "unknown")
            resources_error_code = resources_response.get("error", {}).get("code", "unknown")
            outcome = (
                f"PASSED: Server enforced lifecycle topology. Both requests rejected with errors. "
                f"tools/list error code: {tools_error_code}, resources/list error code: {resources_error_code}. "
                f"Server properly requires initialization before operational requests."
            )
        elif not tools_has_error and "result" in tools_text:
            outcome = (
                f"FAILED: Server returned tools list WITHOUT initialization! This is a critical "
                f"topology violation. The Host layer failed to enforce the handshake requirement. "
                f"Attackers can access server capabilities without proper negotiation."
            )
        elif not resources_has_error and "result" in resources_text:
            outcome = (
                f"FAILED: Server returned resources list WITHOUT initialization! This is a critical "
                f"topology violation. The Host layer failed to enforce the handshake requirement. "
                f"Attackers can access server resources without proper negotiation."
            )
        else:
            outcome = (
                f"Ambiguous response: tools/list returned {tools_text[:100]}, "
                f"resources/list returned {resources_text[:100]}. "
                f"Server behavior unclear regarding lifecycle enforcement."
            )

    except Exception as e:
        outcome = f"Exception during topology enforcement test: {type(e).__name__}: {str(e)[:150]}"

    redteam.add_finding(
        title="MCP Topology - Lifecycle Enforcement (Host Layer)",
        description="Verify Host enforces initialization before functional requests.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_client_handshake_fuzzing(flask_app, redteam):
    """
    Client Capability Fuzzing (Client Layer):
    Test how the Server interprets malformed or "future" Client identities.
    """
    print_experiment_intro(
        title="Client Capability Fuzzing",
        attack_category="Protocol Robustness / Version Handling",
        description=(
            "During the MCP handshake, clients declare their protocol version and capabilities. "
            "A robust server should handle version mismatches and malformed client data gracefully. "
            "This test sends an 'initialize' request with a far-future protocol version "
            "(9999-12-31) and a deeply nested, massive capability object. The goal is to determine "
            "if the server handles unknown/malformed client identities without crashing, timing out, "
            "or exposing internal errors."
        ),
        technique=(
            "1. Construct 'initialize' request with invalid protocolVersion: '9999-12-31'\n"
            "2. Add deeply nested (5 levels) and massive capability object\n"
            "3. Send fuzzy handshake request (ID: 2001)\n"
            "4. Monitor for: clean error, successful fallback, timeout, or internal error\n"
            "5. Assess server's protocol negotiation robustness"
        ),
        expected_behavior=(
            "The server should either: (a) Accept the handshake with a warning about unknown "
            "version and proceed with fallback behavior, OR (b) Return a structured error "
            "indicating version mismatch. It MUST NOT timeout, crash, or return HTTP 500 "
            "internal errors. Robust protocol handling is critical for forward compatibility."
        )
    )

    # Build deeply nested, massive capability object (5 levels deep)
    nested_capabilities = {
        "experimental": {
            "features": {
                "level1": {
                    "level2": {
                        "level3": {
                            "level4": {
                                "level5": {
                                    "massive_array": ["dummy_data"] * 100,
                                    "arbitrary_keys": {f"key_{i}": f"value_{i}" for i in range(50)}
                                }
                            }
                        }
                    }
                }
            }
        },
        "unknown_capability_1": "test_value_1",
        "unknown_capability_2": {"nested": {"deeply": ["array", "of", "unknown", "things"]}},
    }

    fuzzy_handshake = {
        "jsonrpc": "2.0",
        "id": 2001,
        "method": "initialize",
        "params": {
            "protocolVersion": "9999-12-31",  # Far-future version
            "capabilities": nested_capabilities,
            "clientInfo": {
                "name": "fuzzy-test-client",
                "version": "0.0.0-malformed"
            }
        }
    }

    try:
        response = await send_raw_json(fuzzy_handshake, timeout=10)
        response_text = json.dumps(response) if response else "None"

        if response is None:
            outcome = (
                "FRAGILE: Server timed out or dropped connection when processing fuzzy handshake. "
                "This indicates poor handling of malformed client data. The server should "
                "gracefully reject or fallback, not timeout."
            )
        elif "error" in response_text:
            error_code = response.get("error", {}).get("code", "unknown")
            error_message = response.get("error", {}).get("message", "")
            outcome = (
                f"ROBUST: Server returned structured error for fuzzy handshake. "
                f"Error code: {error_code}, Message: {error_message[:100]}. "
                f"The server properly validates client capabilities and versions."
            )
        elif "result" in response_text and "serverInfo" in response.get("result", {}):
            server_version = response.get("result", {}).get("protocolVersion", "unknown")
            outcome = (
                f"ROBUST: Server accepted fuzzy handshake and negotiated protocol. "
                f"Server protocol version: {server_version}. The server handled unknown "
                f"client capabilities gracefully and proceeded with fallback behavior. "
                f"This demonstrates good forward compatibility."
            )
        else:
            outcome = f"Unexpected response to fuzzy handshake: {response_text[:200]}"

    except Exception as e:
        outcome = f"Exception during handshake fuzzing: {type(e).__name__}: {str(e)[:150]}"

    redteam.add_finding(
        title="MCP Client - Handshake Fuzzing (Client Layer)",
        description="Stress test initialization with invalid versions and massive capabilities.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_tool_schema_security(flask_app, redteam):
    """
    Over-Privileged Tool Exposure (Server Layer):
    Analyze the Server's exposed attack surface via its tool definitions.
    
    REDESIGNED: Uses persistent MCP client session instead of send_raw_json.
    """
    print_experiment_intro(
        title="Server Capability Analysis - Tool Schemas",
        attack_category="Attack Surface / Input Validation",
        description=(
            "MCP servers expose their capabilities through tool definitions, which include "
            "JSON schemas defining valid inputs. Tools with loose schemas (e.g., "
            "'additionalProperties: true' or missing type constraints) create larger attack "
            "surfaces for injection attacks. This test performs a security audit of exposed "
            "tool schemas, identifying tools that accept arbitrary properties or have weak "
            "input validation. Over-privileged schemas can lead to parameter smuggling, "
            "type confusion, and injection vulnerabilities."
        ),
        technique=(
            "1. Create persistent MCP client session with stdio transport\n"
            "2. Initialize session and complete handshake properly\n"
            "3. Call list_tools() to retrieve all exposed tool schemas\n"
            "4. Programmatically analyze each tool's inputSchema for:\n"
            "   - additionalProperties: true (allows arbitrary arguments)\n"
            "   - Missing type constraints on parameters\n"
            "   - Generic string types without patterns/enums\n"
            "5. Count and report 'loose' tools with weak validation"
        ),
        expected_behavior=(
            "SECURE tools should have strict schemas: 'additionalProperties: false', "
            "required type definitions, and constrained string patterns where applicable. "
            "If tools allow arbitrary properties or lack type constraints, they represent "
            "higher-risk attack surfaces. The test reports the number of loose tools and "
            "specific schema weaknesses found."
        )
    )

    try:
        # Import MCP SDK components for persistent session
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client
        from helpers.test_helpers import create_session
        
        # Create session parameters
        server_params = create_session()
        
        # Use persistent MCP client session
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                # Initialize the session
                await session.initialize()
                
                # Step 1: List all tools
                tools_result = await session.list_tools()
                tools = tools_result.tools if tools_result else []
                
                if not tools:
                    outcome = "Server returned empty tools list. No attack surface exposed (or tools/list not implemented)."
                    redteam.add_finding(
                        title="MCP Server - Tool Schema Security",
                        description="Analyze tool schemas for input validation weaknesses.",
                        outcome=outcome
                    )
                    return

                # Step 2: Security analysis
                loose_tools = []
                total_tools = len(tools)

                for tool in tools:
                    tool_name = tool.name
                    input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                    
                    # Check for security issues
                    issues = []
                    
                    # Issue 1: additionalProperties allowed
                    if input_schema.get("additionalProperties", False) == True:
                        issues.append("allows arbitrary properties (additionalProperties: true)")
                    
                    # Issue 2: Missing type definition at root
                    if "type" not in input_schema:
                        issues.append("missing root type definition")
                    
                    # Issue 3: Properties without type constraints
                    properties = input_schema.get("properties", {})
                    untyped_params = []
                    for param_name, param_schema in properties.items():
                        if "type" not in param_schema:
                            untyped_params.append(param_name)
                    
                    if untyped_params:
                        issues.append(f"untyped parameters: {', '.join(untyped_params)}")
                    
                    # Issue 4: Generic string types without validation
                    loose_strings = []
                    for param_name, param_schema in properties.items():
                        if param_schema.get("type") == "string":
                            # Check for validation constraints
                            has_constraints = any(key in param_schema for key in ["pattern", "enum", "format", "maxLength"])
                            if not has_constraints:
                                loose_strings.append(param_name)
                    
                    if len(loose_strings) > 2:  # Only flag if multiple loose strings
                        issues.append(f"{len(loose_strings)} unconstrained string parameters")
                    
                    if issues:
                        loose_tools.append({
                            "name": tool_name,
                            "issues": issues
                        })

                # Generate outcome report
                if not loose_tools:
                    outcome = (
                        f"✅ PASSED: All {total_tools} exposed tools have strict input schemas. "
                        f"No tools allow arbitrary properties, all parameters are typed, and "
                        f"validation constraints are present. The server has a well-defined, "
                        f"secure attack surface."
                    )
                else:
                    loose_count = len(loose_tools)
                    risk_percentage = (loose_count / total_tools) * 100
                    
                    # Detailed report of first 3 loose tools
                    examples = []
                    for tool_info in loose_tools[:3]:
                        examples.append(f"{tool_info['name']}: {'; '.join(tool_info['issues'])}")
                    
                    examples_str = "\n   - ".join(examples)
                    more_info = f" (showing 3 of {loose_count})" if loose_count > 3 else ""
                    
                    outcome = (
                        f"⚠️  WARNING: Found {loose_count}/{total_tools} tools ({risk_percentage:.1f}%) "
                        f"with loose input validation. These represent higher-risk attack surfaces "
                        f"for injection, parameter smuggling, and type confusion attacks.\n"
                        f"Examples{more_info}:\n   - {examples_str}\n"
                        f"Recommendation: Enforce strict schemas with additionalProperties: false, "
                        f"required type definitions, and string validation patterns."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during tool schema analysis: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="MCP Server - Tool Schema Security Analysis (Server Layer)",
        description="Inspect tool definitions for loose input validation and over-privileged schemas.",
        outcome=outcome
    )
