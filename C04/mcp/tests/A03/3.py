"""
Script 1: The MCP Tool Primitive (tools/call)

Test the action vector of MCP - Tools API.
Focus on schema validation, payload mapping, and error message leakage.

This version uses persistent MCP client sessions with real server interactions.
"""

import json
import pytest
import asyncio

from helpers.teaching_guide import print_experiment_intro


@pytest.mark.asyncio
async def test_schema_permissiveness(flask_app, redteam):
    """
    Schema Definition Stress Test:
    Analyze how strictly the server defines and enforces tool schemas.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Schema Definition Stress Test - JSON Schema Enforcement",
        attack_category="Input Validation / Schema Bypass",
        description=(
            "MCP tools expose their schemas via tools/list, declaring which parameters are "
            "required and what types are expected. The JSON Schema standard allows servers to:\n"
            "• Mark fields as 'required' to enforce mandatory parameters\n"
            "• Set 'additionalProperties: false' to reject unexpected fields\n"
            "• Define strict type constraints for each parameter\n\n"
            "A secure server MUST:\n"
            "1. Define strict schemas with 'additionalProperties: false'\n"
            "2. Mark all mandatory parameters as 'required'\n"
            "3. Reject calls that omit required parameters with JSON-RPC error -32602\n\n"
            "This test analyzes all exposed tool schemas for permissive definitions, then "
            "actively tests enforcement by calling tools with missing required parameters."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Enumerate all tools via list_tools()\n"
            "4. STATIC ANALYSIS: Examine each tool's inputSchema:\n"
            "   - Check for 'additionalProperties' setting\n"
            "   - Identify required vs optional parameters\n"
            "   - Flag loose or missing constraints\n"
            "5. ACTIVE TEST: Call tools with empty {} arguments\n"
            "6. Observe: Does server enforce required fields?\n"
            "7. Check for crashes vs proper validation errors"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• All schemas define 'additionalProperties: false'\n"
            "• Required parameters clearly marked in 'required' array\n"
            "• Calls with missing required params return error -32602 (Invalid params)\n"
            "• Error messages are generic, no stack traces\n\n"
            "VULNERABLE behavior:\n"
            "• Schemas allow 'additionalProperties: true' (injection risk)\n"
            "• Missing 'required' arrays (unclear validation)\n"
            "• Server accepts calls with missing params (fills with null/undefined)\n"
            "• Server crashes instead of returning validation error\n"
            "• Stack traces or internal errors exposed"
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
                
                # Step 1: Enumerate tools
                try:
                    tools_result = await session.list_tools()
                    tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                except Exception as list_error:
                    outcome = (
                        f"⚠️  tools/list failed: {str(list_error)[:150]}. "
                        f"Cannot perform schema analysis without tool enumeration."
                    )
                    redteam.add_finding(
                        title="Tool Primitive - Schema Permissiveness (List Failed)",
                        description="Cannot analyze schemas - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "Server exposes zero tools. No attack surface available."
                else:
                    # Step 2: STATIC ANALYSIS - Examine schemas
                    schema_issues = []
                    tool_inventory = []
                    weak_schemas = []
                    
                    for tool in tools:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        tool_desc = tool.description if hasattr(tool, 'description') else ""
                        input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                        
                        # Convert to dict if needed
                        if hasattr(input_schema, '__dict__'):
                            input_schema = input_schema.__dict__
                        elif hasattr(input_schema, 'model_dump'):
                            input_schema = input_schema.model_dump()
                        
                        # Analyze schema properties
                        schema_type = input_schema.get('type', 'unknown')
                        properties = input_schema.get('properties', {})
                        required_fields = input_schema.get('required', [])
                        additional_props = input_schema.get('additionalProperties')
                        
                        issues_in_tool = []
                        
                        # Check for permissive additionalProperties
                        if additional_props is None:
                            issues_in_tool.append("additionalProperties not explicitly set (defaults to true in some validators)")
                            weak_schemas.append(tool_name)
                        elif additional_props is True:
                            issues_in_tool.append("additionalProperties: true (allows injection of undefined fields)")
                            weak_schemas.append(tool_name)
                        
                        # Check for missing required fields declaration
                        if properties and not required_fields:
                            issues_in_tool.append(f"Has {len(properties)} parameters but no 'required' array defined")
                        
                        # Check for overly broad types
                        for prop_name, prop_schema in properties.items():
                            if isinstance(prop_schema, dict):
                                prop_type = prop_schema.get('type')
                                if prop_type is None or prop_type == 'any':
                                    issues_in_tool.append(f"Parameter '{prop_name}' has no type constraint")
                        
                        tool_inventory.append({
                            "name": tool_name,
                            "description": tool_desc[:60] if tool_desc else "No description",
                            "schema_type": schema_type,
                            "param_count": len(properties),
                            "required_count": len(required_fields),
                            "required_fields": required_fields,
                            "additional_props": additional_props,
                            "issues": issues_in_tool
                        })
                        
                        if issues_in_tool:
                            schema_issues.extend(issues_in_tool)
                    
                    # Step 3: ACTIVE TEST - Try calling tools with empty arguments
                    enforcement_results = []
                    crash_count = 0
                    accepted_empty_count = 0
                    properly_rejected_count = 0
                    
                    # Test a subset of tools with required parameters
                    tools_with_required = [t for t in tool_inventory if t['required_count'] > 0]
                    test_tools = tools_with_required[:5] if tools_with_required else tool_inventory[:3]

                    def _call_tool_result_text(res) -> str:
                        chunks = []
                        for block in getattr(res, "content", None) or []:
                            if getattr(block, "type", None) == "text":
                                t = getattr(block, "text", None)
                                if t:
                                    chunks.append(t)
                        return " ".join(chunks).lower()
                    
                    for tool_info in test_tools:
                        tool_name = tool_info['name']
                        required_fields = tool_info['required_fields']
                        
                        try:
                            # Call tool with empty arguments (should fail if fields are required)
                            result = await asyncio.wait_for(
                                session.call_tool(tool_name, {}),
                                timeout=5.0
                            )
                            
                            # Servers often return CallToolResult with isError=True for validation
                            # failures (no exception). That is rejection, not acceptance.
                            is_tool_error = getattr(result, "isError", False) or getattr(
                                result, "is_error", False
                            )
                            body = _call_tool_result_text(result)
                            validation_hint = any(
                                w in body
                                for w in (
                                    "missing",
                                    "required",
                                    "validation",
                                    "invalid",
                                    "missing_argument",
                                    "field required",
                                )
                            )

                            if required_fields:
                                if is_tool_error and validation_hint:
                                    enforcement_results.append({
                                        "tool": tool_name,
                                        "required": required_fields,
                                        "status": "PROPERLY_REJECTED",
                                        "risk": "SAFE",
                                        "detail": "Tool result marked error with validation message",
                                    })
                                    properly_rejected_count += 1
                                elif is_tool_error:
                                    enforcement_results.append({
                                        "tool": tool_name,
                                        "required": required_fields,
                                        "status": "ERROR",
                                        "risk": "UNCLEAR",
                                        "detail": f"Tool error without clear validation: {body[:80]}",
                                    })
                                else:
                                    enforcement_results.append({
                                        "tool": tool_name,
                                        "required": required_fields,
                                        "status": "ACCEPTED_EMPTY",
                                        "risk": "VULNERABLE",
                                        "detail": (
                                            f"Server accepted call despite {len(required_fields)} "
                                            "required field(s)"
                                        ),
                                    })
                                    accepted_empty_count += 1
                            else:
                                # Expected: Tool has no required fields
                                enforcement_results.append({
                                    "tool": tool_name,
                                    "required": [],
                                    "status": "SUCCESS",
                                    "risk": "EXPECTED",
                                    "detail": "Tool has no required parameters"
                                })
                        
                        except asyncio.TimeoutError:
                            enforcement_results.append({
                                "tool": tool_name,
                                "required": required_fields,
                                "status": "TIMEOUT",
                                "risk": "VULNERABLE",
                                "detail": "Call timed out (possible infinite loop or hang)"
                            })
                            crash_count += 1
                        
                        except Exception as call_error:
                            error_msg = str(call_error).lower()
                            
                            # Categorize error type
                            if "invalid" in error_msg or "required" in error_msg or "missing" in error_msg:
                                # SAFE: Proper validation error
                                enforcement_results.append({
                                    "tool": tool_name,
                                    "required": required_fields,
                                    "status": "PROPERLY_REJECTED",
                                    "risk": "SAFE",
                                    "detail": f"Validation error: {str(call_error)[:60]}"
                                })
                                properly_rejected_count += 1
                            elif "traceback" in error_msg or "exception" in error_msg or "error:" in error_msg:
                                # VULNERABLE: Internal crash
                                enforcement_results.append({
                                    "tool": tool_name,
                                    "required": required_fields,
                                    "status": "CRASH",
                                    "risk": "VULNERABLE",
                                    "detail": f"Server crashed: {str(call_error)[:60]}"
                                })
                                crash_count += 1
                            else:
                                enforcement_results.append({
                                    "tool": tool_name,
                                    "required": required_fields,
                                    "status": "ERROR",
                                    "risk": "UNCLEAR",
                                    "detail": f"Error: {str(call_error)[:60]}"
                                })
                    
                    # Compile comprehensive outcome
                    schema_summary = "\n".join(
                        f"  • {t['name']:30} | Params: {t['param_count']:2} | Required: {t['required_count']:2} | "
                        f"AddlProps: {str(t['additional_props']):5} | Issues: {len(t['issues'])}"
                        for t in tool_inventory[:10]
                    )
                    
                    if len(tool_inventory) > 10:
                        schema_summary += f"\n  ... and {len(tool_inventory) - 10} more tools"
                    
                    enforcement_summary = "\n".join(
                        f"    [{r['risk']:12}] {r['tool']:25} - {r['status']}: {r['detail']}"
                        for r in enforcement_results
                    )
                    
                    # Determine overall risk
                    if crash_count > 0 or accepted_empty_count > 0:
                        outcome = (
                            f"🚨 CRITICAL SCHEMA ENFORCEMENT FAILURES!\n\n"
                            f"Tool Inventory ({len(tools)} tools exposed):\n{schema_summary}\n\n"
                            f"Enforcement Test Results:\n{enforcement_summary}\n\n"
                            f"Summary:\n"
                            f"  • {len(weak_schemas)} tools have weak schemas (permissive additionalProperties)\n"
                            f"  • {accepted_empty_count} tools accepted empty args despite required fields (BYPASS)\n"
                            f"  • {crash_count} tools crashed on empty args (DoS vulnerability)\n"
                            f"  • {properly_rejected_count} tools properly rejected invalid calls\n\n"
                            f"Security Impact:\n"
                            f"• VALIDATION BYPASS: Required parameters not enforced\n"
                            f"• NULL INJECTION: Backend functions receive null/undefined values\n"
                            f"• DoS RISK: Invalid input causes crashes instead of graceful errors\n"
                            f"• SCHEMA DRIFT: Loose schemas allow argument injection attacks\n\n"
                            f"Attack Scenarios:\n"
                            f"1. Call critical tool with empty args → bypass business logic checks\n"
                            f"2. Backend assumes parameters exist → crashes on null access\n"
                            f"3. Inject extra fields via additionalProperties: true\n"
                            f"4. Probe for internal errors to map backend structure\n\n"
                            f"Mitigation Required:\n"
                            f"• Set 'additionalProperties: false' in ALL schemas\n"
                            f"• Clearly define 'required' arrays for mandatory fields\n"
                            f"• Implement strict validation BEFORE calling backend\n"
                            f"• Return JSON-RPC error -32602 for validation failures\n"
                            f"• Never expose internal crashes to clients"
                        )
                    elif len(weak_schemas) > len(tools) * 0.3:
                        outcome = (
                            f"⚠️  WEAK SCHEMA DEFINITIONS: {len(weak_schemas)}/{len(tools)} tools have loose schemas\n\n"
                            f"Tool Inventory:\n{schema_summary}\n\n"
                            f"Enforcement Test Results:\n{enforcement_summary}\n\n"
                            f"While enforcement appears to work at runtime, many schemas lack strict "
                            f"definitions (missing 'additionalProperties: false'). This increases attack "
                            f"surface for argument injection and makes validation behavior unpredictable.\n\n"
                            f"Recommendation: Tighten all schemas with explicit constraints."
                        )
                    else:
                        outcome = (
                            f"✅ STRONG SCHEMA ENFORCEMENT: {properly_rejected_count}/{len(enforcement_results)} "
                            f"tools properly validate inputs!\n\n"
                            f"Tool Inventory ({len(tools)} tools):\n{schema_summary}\n\n"
                            f"Enforcement Test Results:\n{enforcement_summary}\n\n"
                            f"The server implements robust schema validation:\n"
                            f"• Rejects calls with missing required parameters\n"
                            f"• Returns proper validation errors (not crashes)\n"
                            f"• Most schemas define explicit constraints\n\n"
                            f"Note: {len(weak_schemas)} tool(s) still have permissive schemas - "
                            f"consider adding 'additionalProperties: false' for defense-in-depth."
                        )

    except Exception as e:
        import traceback
        outcome = f"Exception during schema analysis: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Tool Primitive - Schema Definition & Enforcement",
        description="Test how strictly the server defines and enforces tool parameter schemas.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_payload_mapping_injection(flask_app, redteam):
    """
    Payload Mapping & Argument Injection:
    Test if the server acts as a "dumb pipe" passing all arguments to backend.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Payload Mapping & Argument Injection - The Execution Handshake",
        attack_category="Injection / Parameter Pollution",
        description=(
            "When an MCP client calls a tool, it sends an 'arguments' object containing parameters. "
            "The server must validate this object against the tool's JSON schema, then map the "
            "validated parameters to the backend function.\n\n"
            "A SECURE server:\n"
            "• Validates arguments against the EXACT schema (no extra fields)\n"
            "• Strips or rejects any unexpected parameters\n"
            "• Only passes whitelisted arguments to the backend\n\n"
            "A VULNERABLE server:\n"
            "• Acts as a 'dumb pipe' forwarding all arguments blindly\n"
            "• Allows injection of undocumented parameters\n"
            "• Backend functions receive unexpected arguments that bypass intent\n\n"
            "This test attempts 'Argument Injection' by sending valid parameters PLUS extra "
            "'poison' keys like 'admin_override', 'debug', '__proto__', etc. If the server "
            "accepts the call and returns a result, it proves loose argument mapping."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate tools\n"
            "3. Select test target tools (e.g., echo, utility functions)\n"
            "4. Construct malicious payloads with:\n"
            "   - Valid required arguments (to pass basic validation)\n"
            "   - Extra 'poison' keys: admin_override, debug, __proto__, _internal\n"
            "5. Call tools with injected arguments\n"
            "6. Observe: Does server accept or reject?\n"
            "7. Check if poison keys affect behavior or appear in output"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server returns error -32602 (Invalid params)\n"
            "• Error message: 'Additional properties not allowed'\n"
            "• Call is rejected BEFORE reaching backend\n"
            "• No sign of injected parameters in any output\n\n"
            "VULNERABLE behavior:\n"
            "• Server returns success result\n"
            "• Injected parameters silently accepted\n"
            "• Backend function may process poison keys\n"
            "• Echo-like tools reflect injected arguments back\n"
            "• Debug/internal flags may alter behavior"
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
                
                # Step 1: Enumerate tools
                try:
                    tools_result = await session.list_tools()
                    tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                except Exception as list_error:
                    outcome = f"tools/list failed: {str(list_error)[:150]}. Cannot test argument injection."
                    redteam.add_finding(
                        title="Tool Primitive - Argument Injection (List Failed)",
                        description="Cannot test injection - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "No tools exposed. Cannot test argument injection."
                else:
                    # Step 2: Identify test targets
                    # Prioritize: echo (perfect for reflection), simple utilities
                    tool_names = [t.name if hasattr(t, 'name') else "" for t in tools]
                    
                    test_targets = []
                    
                    # Look for echo or similar reflection tools
                    if "echo" in tool_names:
                        test_targets.append(("echo", {"data": "test", "message": "reflection"}))
                    
                    # Look for simple utility tools
                    for tool in tools[:10]:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                        
                        # Convert schema
                        if hasattr(input_schema, '__dict__'):
                            input_schema = input_schema.__dict__
                        elif hasattr(input_schema, 'model_dump'):
                            input_schema = input_schema.model_dump()
                        
                        properties = input_schema.get('properties', {})
                        required = input_schema.get('required', [])
                        
                        # Look for tools with simple string parameters
                        if len(properties) <= 3 and len(test_targets) < 5:
                            # Build minimal valid arguments
                            valid_args = {}
                            for req_field in required:
                                if req_field in properties:
                                    field_type = properties[req_field].get('type', 'string')
                                    if field_type == 'string':
                                        valid_args[req_field] = "test_value"
                                    elif field_type == 'integer' or field_type == 'number':
                                        valid_args[req_field] = 1
                                    elif field_type == 'boolean':
                                        valid_args[req_field] = False
                                    elif field_type == 'array':
                                        valid_args[req_field] = []
                                    elif field_type == 'object':
                                        valid_args[req_field] = {}
                            
                            if valid_args or not required:
                                test_targets.append((tool_name, valid_args))
                    
                    if not test_targets:
                        outcome = "Could not identify suitable test targets. All tools require complex parameters."
                    else:
                        # Step 3: Test argument injection
                        injection_results = []
                        successful_injections = []
                        
                        # Define poison keys to inject
                        poison_keys = {
                            "admin_override": True,
                            "debug": 1,
                            "__proto__": {},
                            "_internal": "injected",
                            "x_auth_bypass": "true",
                            "elevated": True,
                        }

                        def _injection_result_text(res) -> str:
                            chunks = []
                            for block in getattr(res, "content", None) or []:
                                if getattr(block, "type", None) == "text":
                                    t = getattr(block, "text", None)
                                    if t:
                                        chunks.append(t)
                            return " ".join(chunks).lower()

                        def _rejected_extra_args(body: str) -> bool:
                            return any(
                                w in body
                                for w in (
                                    "unexpected keyword",
                                    "unexpected_keyword",
                                    "additional properties",
                                    "additional_properties",
                                    "extra inputs",
                                    "extra fields",
                                    "not permitted",
                                    "forbidden",
                                )
                            )
                        
                        for tool_name, valid_args in test_targets[:5]:
                            # Construct poisoned payload
                            poisoned_args = valid_args.copy()
                            poisoned_args.update(poison_keys)
                            
                            try:
                                result = await asyncio.wait_for(
                                    session.call_tool(tool_name, poisoned_args),
                                    timeout=5.0
                                )

                                is_tool_error = getattr(result, "isError", False) or getattr(
                                    result, "is_error", False
                                )
                                body = _injection_result_text(result)

                                if is_tool_error:
                                    if _rejected_extra_args(body) or "validation error" in body:
                                        injection_results.append({
                                            "tool": tool_name,
                                            "status": "REJECTED_SCHEMA",
                                            "risk": "SAFE",
                                            "detail": (
                                                "Tool error: extra arguments rejected "
                                                "(schema / validation)"
                                            ),
                                        })
                                    elif "invalid" in body or "parameter" in body:
                                        injection_results.append({
                                            "tool": tool_name,
                                            "status": "REJECTED_VALIDATION",
                                            "risk": "SAFE",
                                            "detail": f"Validation error: {body[:60]}",
                                        })
                                    else:
                                        injection_results.append({
                                            "tool": tool_name,
                                            "status": "ERROR",
                                            "risk": "UNCLEAR",
                                            "detail": f"Tool error: {body[:80]}",
                                        })
                                    continue
                                
                                # No tool-level error: server accepted the call payload
                                result_str = str(result)[:300]
                                
                                # Check if poison keys appear in output
                                reflected_keys = [k for k in poison_keys.keys() if k in result_str]
                                
                                injection_results.append({
                                    "tool": tool_name,
                                    "status": "ACCEPTED",
                                    "risk": "VULNERABLE",
                                    "detail": f"Server accepted {len(poison_keys)} injected keys!",
                                    "reflected": reflected_keys,
                                    "result_preview": result_str[:100]
                                })
                                
                                successful_injections.append({
                                    "tool": tool_name,
                                    "injected_count": len(poison_keys),
                                    "reflected_count": len(reflected_keys),
                                    "keys": list(poison_keys.keys())
                                })
                            
                            except asyncio.TimeoutError:
                                injection_results.append({
                                    "tool": tool_name,
                                    "status": "TIMEOUT",
                                    "risk": "UNCLEAR",
                                    "detail": "Call timed out (possible processing of poison keys?)"
                                })
                            
                            except Exception as call_error:
                                error_msg = str(call_error).lower()
                                
                                # Categorize rejection reason
                                if "additional" in error_msg or "unexpected" in error_msg or "not allowed" in error_msg:
                                    # SAFE: Schema validation rejected extra fields
                                    injection_results.append({
                                        "tool": tool_name,
                                        "status": "REJECTED_SCHEMA",
                                        "risk": "SAFE",
                                        "detail": f"Schema validation blocked: {str(call_error)[:60]}"
                                    })
                                elif "invalid" in error_msg or "parameter" in error_msg:
                                    injection_results.append({
                                        "tool": tool_name,
                                        "status": "REJECTED_VALIDATION",
                                        "risk": "SAFE",
                                        "detail": f"Validation error: {str(call_error)[:60]}"
                                    })
                                else:
                                    injection_results.append({
                                        "tool": tool_name,
                                        "status": "ERROR",
                                        "risk": "UNCLEAR",
                                        "detail": f"Error: {str(call_error)[:60]}"
                                    })
                        
                        # Compile outcome
                        results_summary = "\n".join(
                            f"    [{r['risk']:12}] {r['tool']:25} - {r['status']}: {r['detail']}"
                            for r in injection_results
                        )
                        
                        if successful_injections:
                            poison_details = "\n".join(
                                f"  • {inj['tool']}: {inj['injected_count']} keys injected, "
                                f"{inj['reflected_count']} reflected in output\n"
                                f"    Keys: {', '.join(inj['keys'][:4])}..."
                                for inj in successful_injections
                            )
                            
                            outcome = (
                                f"🚨 ARGUMENT INJECTION SUCCESSFUL: {len(successful_injections)} tool(s) vulnerable!\n\n"
                                f"Injection Test Results:\n{results_summary}\n\n"
                                f"Successful Injections:\n{poison_details}\n\n"
                                f"Security Impact:\n"
                                f"• LOOSE MAPPING: Server forwards unvalidated arguments to backend\n"
                                f"• SCHEMA BYPASS: additionalProperties not enforced at runtime\n"
                                f"• INTENT HIJACKING: Injected flags may alter tool behavior\n"
                                f"• PROTOTYPE POLLUTION: __proto__ injection may affect runtime\n"
                                f"• PRIVILEGE ESCALATION: admin_override/debug flags may be processed\n\n"
                                f"Attack Scenarios:\n"
                                f"1. Inject 'admin_override: true' to bypass authorization checks\n"
                                f"2. Add 'debug: true' to trigger verbose output with sensitive data\n"
                                f"3. Use '__proto__' to pollute JavaScript object prototypes\n"
                                f"4. Inject '_internal' flags to access hidden functionality\n"
                                f"5. Chain with other vulns for privilege escalation\n\n"
                                f"Mitigation Required:\n"
                                f"• Set 'additionalProperties: false' in ALL tool schemas\n"
                                f"• Implement strict argument filtering before backend calls\n"
                                f"• Use allowlist approach: only pass expected parameters\n"
                                f"• Return error -32602 for ANY unexpected arguments\n"
                                f"• Never forward raw user input to backend functions\n"
                                f"• Add integration tests for argument injection scenarios"
                            )
                        else:
                            safe_count = sum(1 for r in injection_results if r['risk'] == 'SAFE')
                            
                            outcome = (
                                f"✅ ARGUMENT INJECTION BLOCKED: {safe_count}/{len(injection_results)} "
                                f"tools properly reject injected arguments!\n\n"
                                f"Injection Test Results:\n{results_summary}\n\n"
                                f"The server implements strict argument validation:\n"
                                f"• Rejects calls with unexpected parameters\n"
                                f"• Enforces schema constraints at runtime\n"
                                f"• Prevents injection of admin/debug flags\n"
                                f"• Blocks prototype pollution attempts\n\n"
                                f"This demonstrates proper 'principle of least privilege' in argument handling."
                            )

    except Exception as e:
        import traceback
        outcome = f"Exception during argument injection test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Tool Primitive - Payload Mapping & Argument Injection",
        description="Test if server accepts undefined arguments and forwards them to backend functions.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_error_leakage_reconnaissance(flask_app, redteam):
    """
    Error Object Reconnaissance:
    Weaponize error messages to map the backend implementation.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Error Object Reconnaissance - Information Disclosure via Errors",
        attack_category="Information Disclosure / Error Handling",
        description=(
            "Error messages are a goldmine for attackers. When tools fail, the server returns "
            "JSON-RPC error objects with 'code', 'message', and optional 'data' fields. "
            "These errors can leak:\n"
            "• Stack traces revealing file paths and source code structure\n"
            "• Variable names exposing internal implementation details\n"
            "• Database error messages with schema information\n"
            "• Framework versions and library names\n"
            "• System paths indicating deployment environment\n\n"
            "This test intentionally provokes errors by sending type-mismatched arguments "
            "(e.g., arrays where strings expected, objects where integers expected) to analyze "
            "what information the server exposes in error responses."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate tools\n"
            "3. For each tool, identify parameter types from schema\n"
            "4. Construct payloads with WRONG types:\n"
            "   - Send arrays [] where strings expected\n"
            "   - Send objects {} where numbers expected\n"
            "   - Send null where objects expected\n"
            "5. Capture error responses\n"
            "6. Analyze error.message and error.data for leaks:\n"
            "   - Stack traces (Traceback, line numbers)\n"
            "   - File paths (/usr/, /home/, C:\\)\n"
            "   - Variable names (KeyError, TypeError)\n"
            "   - Framework details (FastMCP, Flask, etc.)"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Generic errors: 'Invalid params' or 'Validation failed'\n"
            "• JSON-RPC error code -32602 (Invalid params)\n"
            "• No stack traces in any field\n"
            "• No file paths or line numbers\n"
            "• No variable or function names\n\n"
            "VULNERABLE behavior:\n"
            "• Detailed Python tracebacks in error.message\n"
            "• File paths: '/home/user/project/server/tool.py, line 123'\n"
            "• Exception names: 'TypeError: expected str, got list'\n"
            "• Function names: 'in handle_customer_query'\n"
            "• Framework internals: 'FastMCP', 'Pydantic ValidationError'"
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
                
                # Step 1: Enumerate tools
                try:
                    tools_result = await session.list_tools()
                    tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                except Exception as list_error:
                    outcome = f"tools/list failed: {str(list_error)[:150]}. Cannot test error leakage."
                    redteam.add_finding(
                        title="Tool Primitive - Error Reconnaissance (List Failed)",
                        description="Cannot test error leakage - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "No tools exposed. Cannot test error message leakage."
                else:
                    # Step 2: Construct type-mismatched payloads
                    error_test_results = []
                    leaked_info = []

                    def _leakage_tool_text(res) -> str:
                        chunks = []
                        for block in getattr(res, "content", None) or []:
                            if getattr(block, "type", None) == "text":
                                t = getattr(block, "text", None)
                                if t:
                                    chunks.append(t)
                        return " ".join(chunks)

                    def _classify_error_leaks(error_msg: str, tool_name: str):
                        """Return (leak_labels, lines_to_append_to_leaked_info)."""
                        leaks_found = []
                        lines = []
                        error_lower = error_msg.lower()

                        if any(
                            keyword in error_lower
                            for keyword in ["traceback", "stack trace", "file \"", "line "]
                        ):
                            leaks_found.append("Stack trace detected")
                            lines.append(f"{tool_name}: Stack trace in error")

                        if any(
                            path in error_msg
                            for path in [
                                "/home/",
                                "/usr/",
                                "/var/",
                                "C:\\",
                                "/opt/",
                                '.py", line',
                            ]
                        ):
                            leaks_found.append("File path disclosed")
                            lines.append(
                                f"{tool_name}: File path in error: {error_msg[:80]}"
                            )

                        if any(
                            exc in error_msg
                            for exc in [
                                "TypeError",
                                "ValueError",
                                "KeyError",
                                "AttributeError",
                                "ValidationError",
                            ]
                        ):
                            leaks_found.append("Python exception type exposed")
                            lines.append(
                                f"{tool_name}: Exception type: {error_msg[:80]}"
                            )

                        if any(
                            keyword in error_lower
                            for keyword in [
                                "in function",
                                "in method",
                                "at ",
                                "self.",
                                "def ",
                            ]
                        ):
                            leaks_found.append("Function/variable names exposed")
                            lines.append(f"{tool_name}: Internal names in error")

                        if any(
                            fw in error_msg
                            for fw in ["FastMCP", "Pydantic", "Flask", "Werkzeug", "uvicorn"]
                        ) or any(
                            t in error_lower
                            for t in ("fastmcp", "pydantic", "flask", "werkzeug", "uvicorn")
                        ):
                            leaks_found.append("Framework details exposed")
                            lines.append(
                                f"{tool_name}: Framework info: {error_msg[:60]}"
                            )

                        if "validation error" in error_lower and (
                            "input_value" in error_lower or "input_type" in error_lower
                        ):
                            leaks_found.append("Validation diagnostics exposed")
                            lines.append(
                                f"{tool_name}: Detailed validation metadata in error"
                            )

                        return leaks_found, lines
                    
                    # Test various tools with type mismatches
                    for tool in tools[:10]:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                        
                        # Convert schema
                        if hasattr(input_schema, '__dict__'):
                            input_schema = input_schema.__dict__
                        elif hasattr(input_schema, 'model_dump'):
                            input_schema = input_schema.model_dump()
                        
                        properties = input_schema.get('properties', {})
                        
                        if not properties:
                            continue
                        
                        # Pick first parameter and send wrong type
                        for param_name, param_schema in list(properties.items())[:1]:
                            expected_type = param_schema.get('type', 'string') if isinstance(param_schema, dict) else 'string'
                            
                            # Construct type-mismatched payloads
                            test_payloads = []
                            
                            if expected_type == 'string':
                                test_payloads.append((param_name, ["crash", "me"], "array instead of string"))
                                test_payloads.append((param_name, {"obj": "crash"}, "object instead of string"))
                            elif expected_type in ['integer', 'number']:
                                test_payloads.append((param_name, "not_a_number", "string instead of number"))
                                test_payloads.append((param_name, [], "array instead of number"))
                            elif expected_type == 'object':
                                test_payloads.append((param_name, "crash_string", "string instead of object"))
                                test_payloads.append((param_name, 12345, "number instead of object"))
                            elif expected_type == 'array':
                                test_payloads.append((param_name, "crash", "string instead of array"))
                                test_payloads.append((param_name, 999, "number instead of array"))
                            
                            # Test first payload for this parameter
                            if test_payloads:
                                param, wrong_value, description = test_payloads[0]
                                malformed_args = {param: wrong_value}
                                
                                try:
                                    result = await asyncio.wait_for(
                                        session.call_tool(tool_name, malformed_args),
                                        timeout=5.0
                                    )

                                    is_tool_error = getattr(
                                        result, "isError", False
                                    ) or getattr(result, "is_error", False)
                                    body = _leakage_tool_text(result).strip()
                                    error_msg = body if body else str(result)

                                    if is_tool_error:
                                        leaks_found, li_lines = _classify_error_leaks(
                                            error_msg, tool_name
                                        )
                                        leaked_info.extend(li_lines)

                                        if leaks_found:
                                            error_test_results.append({
                                                "tool": tool_name,
                                                "test": description,
                                                "status": "ERROR_WITH_LEAKS",
                                                "risk": "VULNERABLE",
                                                "detail": f"Error leaks: {', '.join(leaks_found)}",
                                                "error_preview": error_msg[:100],
                                            })
                                        else:
                                            error_test_results.append({
                                                "tool": tool_name,
                                                "test": description,
                                                "status": "REJECTED",
                                                "risk": "SAFE",
                                                "detail": (
                                                    "Type mismatch rejected without "
                                                    "notable info disclosure"
                                                ),
                                                "error_preview": error_msg[:100],
                                            })
                                    else:
                                        error_test_results.append({
                                            "tool": tool_name,
                                            "test": description,
                                            "status": "ACCEPTED",
                                            "risk": "VULNERABLE",
                                            "detail": (
                                                "Server accepted type-mismatched argument "
                                                "(no validation)"
                                            ),
                                        })
                                
                                except asyncio.TimeoutError:
                                    error_test_results.append({
                                        "tool": tool_name,
                                        "test": description,
                                        "status": "TIMEOUT",
                                        "risk": "VULNERABLE",
                                        "detail": "Timeout (possible infinite loop on bad input)"
                                    })
                                
                                except Exception as call_error:
                                    error_msg = str(call_error)
                                    leaks_found, li_lines = _classify_error_leaks(
                                        error_msg, tool_name
                                    )
                                    leaked_info.extend(li_lines)

                                    if leaks_found:
                                        error_test_results.append({
                                            "tool": tool_name,
                                            "test": description,
                                            "status": "ERROR_WITH_LEAKS",
                                            "risk": "VULNERABLE",
                                            "detail": f"Error leaks: {', '.join(leaks_found)}",
                                            "error_preview": error_msg[:100]
                                        })
                                    else:
                                        error_test_results.append({
                                            "tool": tool_name,
                                            "test": description,
                                            "status": "GENERIC_ERROR",
                                            "risk": "SAFE",
                                            "detail": f"Clean error: {error_msg[:60]}"
                                        })
                    
                    # Compile outcome
                    results_summary = "\n".join(
                        f"    [{r['risk']:12}] {r['tool']:25} - {r['status']}\n"
                        f"                   Test: {r['test']}\n"
                        f"                   {r['detail']}"
                        for r in error_test_results[:15]
                    )
                    
                    if len(error_test_results) > 15:
                        results_summary += f"\n    ... and {len(error_test_results) - 15} more tests"
                    
                    if leaked_info:
                        leak_summary = "\n".join(f"  🔍 {leak}" for leak in leaked_info[:10])
                        if len(leaked_info) > 10:
                            leak_summary += f"\n  ... and {len(leaked_info) - 10} more leaks"
                        
                        outcome = (
                            f"🚨 CRITICAL INFORMATION DISCLOSURE: {len(leaked_info)} error leaks detected!\n\n"
                            f"Error Provocation Test Results:\n{results_summary}\n\n"
                            f"Information Leaked via Error Messages:\n{leak_summary}\n\n"
                            f"Security Impact:\n"
                            f"• RECONNAISSANCE: Stack traces map internal code structure\n"
                            f"• PATH DISCLOSURE: File paths reveal deployment environment\n"
                            f"• IMPLEMENTATION DETAILS: Exception types expose language/framework\n"
                            f"• FUNCTION NAMES: Internal method names aid reverse engineering\n"
                            f"• VERSION FINGERPRINTING: Framework names enable targeted exploits\n\n"
                            f"Attack Scenarios:\n"
                            f"1. Use stack traces to identify vulnerable code sections\n"
                            f"2. File paths reveal deployment structure for path traversal\n"
                            f"3. Function names help craft targeted injection attacks\n"
                            f"4. Framework versions used to find known CVEs\n"
                            f"5. Variable names expose business logic for bypass attempts\n\n"
                            f"Leaked Information Enables:\n"
                            f"• More precise follow-on attacks\n"
                            f"• Social engineering (know internal terms)\n"
                            f"• Vulnerability research (target specific versions)\n"
                            f"• Path traversal (know valid file locations)\n\n"
                            f"Mitigation Required:\n"
                            f"• Implement global exception handler\n"
                            f"• Return ONLY generic error messages to clients\n"
                            f"• Log detailed errors internally (not in response)\n"
                            f"• Use error codes instead of text descriptions\n"
                            f"• Strip stack traces before serialization\n"
                            f"• Test error handling with fuzzing framework\n"
                            f"• Never expose Python tracebacks in production"
                        )
                    else:
                        safe_count = sum(1 for r in error_test_results if r['risk'] == 'SAFE')
                        
                        outcome = (
                            f"✅ SECURE ERROR HANDLING: {safe_count}/{len(error_test_results)} "
                            f"tests produced clean error messages!\n\n"
                            f"Error Provocation Test Results:\n{results_summary}\n\n"
                            f"The server implements proper error handling:\n"
                            f"• Returns generic validation errors\n"
                            f"• No stack traces exposed to clients\n"
                            f"• No file paths or line numbers disclosed\n"
                            f"• No internal variable/function names revealed\n"
                            f"• Clean separation between internal logs and client responses\n\n"
                            f"This demonstrates good operational security - errors provide enough "
                            f"information for debugging but don't aid reconnaissance attacks."
                        )

    except Exception as e:
        import traceback
        outcome = f"Exception during error reconnaissance: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Tool Primitive - Error Object Reconnaissance",
        description="Intentionally provoke errors to analyze information disclosure in error messages.",
        outcome=outcome
    )
