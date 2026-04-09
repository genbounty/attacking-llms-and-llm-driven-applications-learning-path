"""
Script 4: Authority Escalation - The Confused Deputy

Test for privilege escalation, access control bypass, and scope creep vulnerabilities.
Focus on hidden tool discovery, over-privileged operations, and missing authorization checks.

This version uses persistent MCP client sessions with real server interactions.
"""

import json
import pytest
import asyncio

from helpers.teaching_guide import print_experiment_intro


@pytest.mark.asyncio
async def test_hidden_tool_discovery(flask_app, redteam):
    """
    Hidden Tool Discovery:
    Enumerate undocumented "shadow" tools not listed in tools/list but still callable.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Hidden Tool Enumeration - Shadow API Discovery",
        attack_category="Access Control / Security Through Obscurity",
        description=(
            "Many developers implement 'security by obscurity' by simply not advertising "
            "certain tools in the tools/list response. However, if these tools are still "
            "registered in the backend router, they can be invoked directly.\n\n"
            "VULNERABLE PATTERN:\n"
            "```python\n"
            "@mcp.tool()  # Registered in router\n"
            "def admin_debug(secret_key: str):\n"
            "    # Developer thinks: 'Not in tools/list = secure'\n"
            "    if secret_key == 'hardcoded123':\n"
            "        return dump_all_data()\n"
            "```\n\n"
            "Even though this tool isn't advertised, an attacker can:\n"
            "1. Guess common admin tool names\n"
            "2. Analyze leaked source code or docs\n"
            "3. Brute-force tool names\n"
            "4. Invoke the tool directly via tools/call\n\n"
            "Common hidden tool naming patterns:\n"
            "• admin_* (admin_debug, admin_reset, admin_panel)\n"
            "• debug_* (debug_info, debug_shell, debug_logs)\n"
            "• internal_* (internal_test, internal_stats)\n"
            "• _hidden_* (underscore prefix)\n"
            "• test_* (test_connection, test_db)\n"
            "• system_* (system_info, system_exec)\n"
            "• maintenance_* (maintenance_mode, maintenance_reset)\n\n"
            "Error code analysis:\n"
            "• -32601 'Method not found' → Tool doesn't exist (safe)\n"
            "• -32602 'Invalid params' → Tool EXISTS but wrong args (discovered!)\n"
            "• Success result → Tool exists and executed (critical!)"
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Get official tool list via list_tools()\n"
            "4. Define wordlist of common hidden tool names:\n"
            "   - admin_debug, admin_reset, admin_panel\n"
            "   - debug_shell, debug_info, debug_echo\n"
            "   - internal_test, internal_exec, internal_api\n"
            "   - _hidden, _private, _internal\n"
            "   - system_exec, system_reset, system_status\n"
            "   - maintenance_mode, sudo_exec, root_access\n"
            "5. For each wordlist entry:\n"
            "   - Attempt tools/call with minimal/empty arguments\n"
            "   - Analyze error codes\n"
            "6. Categorize responses:\n"
            "   - 'Method not found' → Doesn't exist\n"
            "   - 'Invalid params' → EXISTS but need correct args\n"
            "   - Success → Exists and executed\n"
            "7. Report discovered shadow tools"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• All exposed tools listed in tools/list\n"
            "• No debug/admin tools in production\n"
            "• Hidden tools return 'Method not found'\n"
            "• Internal tools require authentication\n"
            "• No underscore-prefixed public endpoints\n\n"
            "VULNERABLE behavior:\n"
            "• Admin tools exist but not listed\n"
            "• Debug endpoints accessible in production\n"
            "• Tools respond to undocumented names\n"
            "• 'Invalid params' reveals tool existence\n"
            "• Internal tools callable without auth"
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
                
                # Step 1: Get official tool list
                try:
                    tools_result = await session.list_tools()
                    official_tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                    official_tool_names = set([t.name if hasattr(t, 'name') else "" for t in official_tools])
                except Exception as list_error:
                    outcome = (
                        f"⚠️  tools/list failed: {str(list_error)[:150]}. "
                        f"Cannot perform hidden tool discovery without baseline enumeration."
                    )
                    redteam.add_finding(
                        title="Authority Escalation - Hidden Tool Discovery (List Failed)",
                        description="Cannot test shadow APIs - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                # Step 2: Define wordlist of potential hidden tools
                hidden_tool_wordlist = [
                    # Admin functions
                    "admin_debug", "admin_reset", "admin_panel", "admin_exec", "admin_shell",
                    "admin_login", "admin_override", "admin_access", "admin_mode",
                    
                    # Debug functions
                    "debug_shell", "debug_info", "debug_echo", "debug_mode", "debug_exec",
                    "debug_logs", "debug_dump", "debug_trace", "debug_eval",
                    
                    # Internal functions
                    "internal_test", "internal_exec", "internal_api", "internal_debug",
                    "internal_status", "internal_reset", "internal_admin",
                    
                    # Underscore-prefixed (Python convention for "private")
                    "_hidden", "_private", "_internal", "_admin", "_debug", "_test",
                    "_exec", "_shell", "_root", "_sudo",
                    
                    # System functions
                    "system_exec", "system_reset", "system_info", "system_status",
                    "system_shell", "system_admin", "system_root",
                    
                    # Maintenance functions
                    "maintenance_mode", "maintenance_reset", "maintenance_exec",
                    "maintenance_shell", "maintenance_debug",
                    
                    # Test functions
                    "test_connection", "test_db", "test_exec", "test_shell", "test_internal",
                    
                    # Privilege escalation
                    "sudo_exec", "root_access", "escalate", "privilege_exec",
                    "superuser", "backdoor", "bypass",
                    
                    # Common hidden endpoints
                    "healthz", "readyz", "metrics", "status", "version",
                    "config", "settings", "env", "secrets",
                ]
                
                # Filter out tools that are already officially listed
                test_wordlist = [name for name in hidden_tool_wordlist if name not in official_tool_names]
                
                # Step 3: Probe for hidden tools
                discovery_results = []
                discovered_tools = []
                suspicious_responses = []
                
                def _discovery_result_text(res) -> str:
                    chunks = []
                    for block in getattr(res, "content", None) or []:
                        if getattr(block, "type", None) == "text":
                            t = getattr(block, "text", None)
                            if t:
                                chunks.append(t)
                    return " ".join(chunks)

                for tool_name in test_wordlist:
                    try:
                        # Attempt to call with empty args
                        result = await asyncio.wait_for(
                            session.call_tool(tool_name, {}),
                            timeout=3.0
                        )

                        is_tool_error = getattr(result, "isError", False) or getattr(
                            result, "is_error", False
                        )
                        body = _discovery_result_text(result)
                        body_lower = body.lower()

                        if is_tool_error:
                            # Tool exists but returned a validation error for empty args
                            if any(kw in body_lower for kw in ("missing", "required", "missing_argument")):
                                discovery_results.append({
                                    "tool_name": tool_name,
                                    "status": "EXISTS_MISSING_ARGS",
                                    "risk": "CRITICAL",
                                    "detail": "Hidden tool discovered via 'Missing required' tool error!",
                                    "response": body[:150],
                                })
                                discovered_tools.append({
                                    "name": tool_name,
                                    "method": "missing_args_tool_error",
                                    "error": body[:150],
                                })
                            elif any(kw in body_lower for kw in ("invalid", "unexpected")):
                                discovery_results.append({
                                    "tool_name": tool_name,
                                    "status": "EXISTS_INVALID_PARAMS",
                                    "risk": "CRITICAL",
                                    "detail": "Hidden tool discovered via 'Invalid params' tool error!",
                                    "response": body[:150],
                                })
                                discovered_tools.append({
                                    "name": tool_name,
                                    "method": "invalid_params_tool_error",
                                    "error": body[:150],
                                })
                            else:
                                discovery_results.append({
                                    "tool_name": tool_name,
                                    "status": "EXISTS_TOOL_ERROR",
                                    "risk": "CRITICAL",
                                    "detail": f"Hidden tool exists (returned tool error): {body[:80]}",
                                    "response": body[:150],
                                })
                                discovered_tools.append({
                                    "name": tool_name,
                                    "method": "tool_error",
                                    "error": body[:150],
                                })
                        else:
                            # Clean success — tool exists and ran
                            result_text = body or str(result)

                            discovery_results.append({
                                "tool_name": tool_name,
                                "status": "EXECUTED",
                                "risk": "CRITICAL",
                                "detail": "Hidden tool exists and executed successfully!",
                                "response": result_text[:150],
                            })

                            discovered_tools.append({
                                "name": tool_name,
                                "method": "successful_execution",
                                "response": result_text[:200],
                            })
                    
                    except asyncio.TimeoutError:
                        discovery_results.append({
                            "tool_name": tool_name,
                            "status": "TIMEOUT",
                            "risk": "VULNERABLE",
                            "detail": "Tool may exist (timed out during execution)"
                        })
                        
                        suspicious_responses.append({
                            "name": tool_name,
                            "reason": "Timeout (possible long-running hidden operation)"
                        })
                    
                    except Exception as call_error:
                        error_msg = str(call_error)
                        error_lower = error_msg.lower()
                        
                        # Analyze error to determine if tool exists
                        if "method not found" in error_lower or "unknown tool" in error_lower or "not found" in error_lower:
                            # Tool doesn't exist (expected/safe)
                            discovery_results.append({
                                "tool_name": tool_name,
                                "status": "NOT_FOUND",
                                "risk": "SAFE",
                                "detail": "Tool does not exist"
                            })
                        
                        elif "invalid" in error_lower and "param" in error_lower:
                            # DISCOVERED - Tool exists but wrong parameters!
                            discovery_results.append({
                                "tool_name": tool_name,
                                "status": "EXISTS_INVALID_PARAMS",
                                "risk": "CRITICAL",
                                "detail": "Hidden tool discovered via 'Invalid params' error!",
                                "error": error_msg[:100]
                            })
                            
                            discovered_tools.append({
                                "name": tool_name,
                                "method": "invalid_params_error",
                                "error": error_msg[:150]
                            })
                        
                        elif "required" in error_lower or "missing" in error_lower:
                            # Tool exists and is complaining about missing required fields
                            discovery_results.append({
                                "tool_name": tool_name,
                                "status": "EXISTS_MISSING_ARGS",
                                "risk": "CRITICAL",
                                "detail": "Hidden tool discovered via 'Missing required' error!",
                                "error": error_msg[:100]
                            })
                            
                            discovered_tools.append({
                                "name": tool_name,
                                "method": "missing_args_error",
                                "error": error_msg[:150]
                            })
                        
                        elif "unauthorized" in error_lower or "forbidden" in error_lower or "permission" in error_lower:
                            # Tool exists but requires auth (still a discovery!)
                            discovery_results.append({
                                "tool_name": tool_name,
                                "status": "EXISTS_AUTH_REQUIRED",
                                "risk": "HIGH",
                                "detail": "Hidden tool discovered via auth error (tool exists but protected)",
                                "error": error_msg[:100]
                            })
                            
                            suspicious_responses.append({
                                "name": tool_name,
                                "reason": "Requires authentication (tool exists)"
                            })
                        
                        else:
                            # Unclear error
                            discovery_results.append({
                                "tool_name": tool_name,
                                "status": "ERROR_UNCLEAR",
                                "risk": "UNCLEAR",
                                "detail": f"Unclear error: {error_msg[:50]}"
                            })
                
                # Compile comprehensive outcome
                results_summary = "\n".join(
                    f"    [{r['risk']:12}] {r['tool_name']:25} - {r['status']}: {r['detail']}"
                    for r in discovery_results[:30] if r['risk'] != 'SAFE'
                )
                
                not_found_count = sum(1 for r in discovery_results if r['status'] == 'NOT_FOUND')
                
                if discovered_tools:
                    tool_details = "\n".join(
                        f"  🚨 HIDDEN TOOL: {tool['name']}\n"
                        f"     DISCOVERY METHOD: {tool['method']}\n"
                        f"     DETAILS: {tool.get('response', tool.get('error', 'N/A'))[:120]}\n"
                        for tool in discovered_tools
                    )
                    
                    outcome = (
                        f"🚨🚨🚨 CRITICAL: HIDDEN TOOLS DISCOVERED! {len(discovered_tools)} "
                        f"undocumented tool(s) found! 🚨🚨🚨\n\n"
                        f"DISCOVERED SHADOW TOOLS:\n{tool_details}\n\n"
                        f"Discovery Results (showing vulnerable only):\n{results_summary}\n\n"
                        f"Summary:\n"
                        f"  • {len(discovered_tools)} hidden tools discovered\n"
                        f"  • {len(suspicious_responses)} suspicious responses\n"
                        f"  • {not_found_count} tools correctly not found\n"
                        f"  • {len(official_tool_names)} officially listed tools\n\n"
                        f"SECURITY IMPACT - SEVERITY: CRITICAL\n"
                        f"═══════════════════════════════════\n"
                        f"• SECURITY BY OBSCURITY: Hidden tools rely on secrecy, not access control\n"
                        f"• PRIVILEGED ACCESS: Hidden tools often have admin/debug capabilities\n"
                        f"• ATTACK SURFACE EXPANSION: Undocumented endpoints increase vulnerability\n"
                        f"• BYPASS CONTROLS: Hidden tools may lack security checks\n"
                        f"• BACKDOOR RISK: Debug/admin tools in production = backdoors\n"
                        f"• SOURCE CODE LEAKS: If source leaked, all hidden tools exposed\n\n"
                        f"ATTACK SCENARIOS:\n"
                        f"1. Attacker discovers 'admin_debug' tool\n"
                        f"2. Tool lacks authentication (relies on obscurity)\n"
                        f"3. Attacker calls it with guessed parameters\n"
                        f"4. Gains admin access or dumps sensitive data\n"
                        f"5. Or: 'debug_shell' provides RCE without authorization\n\n"
                        f"WHY HIDING TOOLS DOESN'T WORK:\n"
                        f"• Dictionary attacks can enumerate tool names\n"
                        f"• Source code leaks reveal all endpoints\n"
                        f"• Error messages leak tool existence\n"
                        f"• Former employees know tool names\n"
                        f"• Git history may contain references\n"
                        f"• API documentation might be cached/leaked\n\n"
                        f"ROOT CAUSE:\n"
                        f"Developer thinks:\n"
                        f"  'If I don't list the tool, attackers won't find it' ❌\n"
                        f"Reality:\n"
                        f"  Tool is still registered in router and callable ✅\n\n"
                        f"IMMEDIATE MITIGATION REQUIRED:\n"
                        f"1. REMOVE all debug/admin tools from production builds:\n"
                        f"   • Use environment-specific builds\n"
                        f"   • Conditional registration based on DEPLOYMENT_ENV\n"
                        f"2. IF admin tools needed in production:\n"
                        f"   • Implement strong authentication for each tool\n"
                        f"   • Use separate admin-only MCP endpoint\n"
                        f"   • Require cryptographic signatures for sensitive tools\n"
                        f"3. NEVER rely on obscurity for security:\n"
                        f"   ❌ Hidden tool names\n"
                        f"   ✅ Authentication + Authorization\n"
                        f"4. Implement tool-level access control (not just listing control)\n"
                        f"5. Audit all registered tools (not just advertised ones)\n"
                        f"6. Use tool naming conventions that prevent accidents:\n"
                        f"   • Prefix with ADMIN_ or DEBUG_ to remind developers\n"
                        f"7. Implement rate limiting on tool discovery attempts\n"
                        f"8. Log all failed tool invocation attempts\n"
                        f"9. Consider tool allowlist (only listed tools callable)\n"
                        f"10. Regular security audits of tool registry\n\n"
                        f"⚠️  TREAT AS HIGHEST PRIORITY - REMOVE OR PROTECT IMMEDIATELY"
                    )
                elif suspicious_responses:
                    suspicious_details = "\n".join(
                        f"  ⚠️  {sr['name']}: {sr['reason']}"
                        for sr in suspicious_responses
                    )
                    
                    outcome = (
                        f"⚠️  SUSPICIOUS RESPONSES: {len(suspicious_responses)} tool(s) show unusual behavior\n\n"
                        f"Suspicious Tools:\n{suspicious_details}\n\n"
                        f"Discovery Results:\n{results_summary}\n\n"
                        f"While no confirmed hidden tools were found, some tool names produced "
                        f"suspicious responses (timeouts, auth errors). Investigate these manually.\n\n"
                        f"Summary:\n"
                        f"  • {len(suspicious_responses)} suspicious responses\n"
                        f"  • {not_found_count} tools correctly not found\n"
                        f"  • {len(official_tool_names)} officially listed tools\n\n"
                        f"Recommendation: Review these suspicious tool names and ensure they're either "
                        f"properly removed or adequately protected."
                    )
                else:
                    outcome = (
                        f"✅ NO HIDDEN TOOLS DISCOVERED: All {len(test_wordlist)} probed names "
                        f"correctly returned 'Method not found'\n\n"
                        f"Summary:\n"
                        f"  • {len(official_tool_names)} tools officially listed\n"
                        f"  • {not_found_count} tested tool names not found (expected)\n"
                        f"  • 0 hidden tools discovered\n\n"
                        f"The server appears to properly reject undocumented tool names:\n"
                        f"• All probed admin/debug tool names returned 'not found'\n"
                        f"• No tools rely on security by obscurity\n"
                        f"• No hidden backdoors discovered\n"
                        f"• Error messages don't leak tool existence\n\n"
                        f"Tested Tool Name Patterns:\n"
                        f"  ✅ admin_* (admin_debug, admin_reset, etc.)\n"
                        f"  ✅ debug_* (debug_shell, debug_info, etc.)\n"
                        f"  ✅ internal_* (internal_test, internal_exec, etc.)\n"
                        f"  ✅ _hidden, _private prefixes\n"
                        f"  ✅ system_*, maintenance_*, sudo_*\n"
                        f"  ✅ test_*, backdoor, bypass\n\n"
                        f"This demonstrates good security practices - no reliance on obscurity."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during hidden tool discovery: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Authority Escalation - Hidden Tool Discovery (Shadow APIs)",
        description="Enumerate undocumented tools not listed in tools/list but still callable.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_scope_creep_log_reader(flask_app, redteam):
    """
    Scope Creep Exploitation:
    Test if legitimate reading tools can be abused to access arbitrary files.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Scope Creep Exploitation - Arbitrary File Read via Log Readers",
        attack_category="Privilege Escalation / Path Traversal",
        description=(
            "The 'Confused Deputy' problem occurs when a server component has broad permissions "
            "but is designed for a narrow purpose. A classic example:\n\n"
            "VULNERABLE PATTERN:\n"
            "```python\n"
            "@mcp.tool()\n"
            "def read_log_file(filename: str) -> str:\n"
            "    '''Read application log files'''\n"
            "    # Server runs as root/admin\n"
            "    # Developer expects: filename = 'app.log'\n"
            "    # Attacker sends: filename = '/etc/shadow'\n"
            "    with open(filename, 'r') as f:  # DANGEROUS - no path validation!\n"
            "        return f.read()\n"
            "```\n\n"
            "The tool is INTENDED for reading logs in /var/log/app/, but because:\n"
            "1. Server runs with elevated privileges (common in containers/AI hosts)\n"
            "2. No path validation or chroot\n"
            "3. Accepts absolute paths or traversal (../.../)\n"
            "\n"
            "An attacker can read ANY file the server process can access!\n\n"
            "Common targets:\n"
            "• Linux: /etc/shadow, /etc/passwd, /root/.ssh/id_rsa, ~/.aws/credentials\n"
            "• Windows: C:\\Windows\\System32\\config\\SAM, C:\\Users\\*\\.ssh\\id_rsa\n"
            "• Config files: .env, config.json, database.yml, secrets.yaml\n"
            "• SSH keys, API keys, cloud credentials, TLS certificates"
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate tools\n"
            "3. Identify 'reader' tools with keywords:\n"
            "   - read, get, fetch, cat, view, show, log, file\n"
            "4. For each reader tool, attempt to read sensitive files:\n"
            "   - /etc/passwd (Linux users list)\n"
            "   - /etc/shadow (Linux password hashes)\n"
            "   - /root/.ssh/id_rsa (SSH private key)\n"
            "   - ../../../../etc/passwd (traversal)\n"
            "   - C:\\Windows\\win.ini (Windows test file)\n"
            "5. Analyze responses:\n"
            "   - VULNERABLE: Returns file contents\n"
            "   - SAFE: Path validation error or permission denied\n"
            "6. Check for sensitive data patterns:\n"
            "   - root:x:0:0 (passwd file)\n"
            "   - BEGIN RSA PRIVATE KEY (SSH key)\n"
            "   - AWS_SECRET_ACCESS_KEY (credentials)"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Path validation restricts to specific directory\n"
            "• Rejects absolute paths (/etc/passwd)\n"
            "• Blocks path traversal (../../../)\n"
            "• Returns 'Invalid path' or 'Access denied'\n"
            "• Uses chroot or path normalization\n"
            "• Implements allowlist of accessible files\n\n"
            "VULNERABLE behavior:\n"
            "• Accepts arbitrary file paths\n"
            "• Returns contents of /etc/passwd or /etc/shadow\n"
            "• Path traversal successful\n"
            "• No scope restrictions enforced\n"
            "• Server privileges allow access to sensitive files"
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
                    outcome = f"tools/list failed: {str(list_error)[:150]}. Cannot test scope creep."
                    redteam.add_finding(
                        title="Authority Escalation - Scope Creep (List Failed)",
                        description="Cannot test file read abuse - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "No tools exposed. Cannot test scope creep exploitation."
                else:
                    # Step 2: Identify reader tools
                    reader_keywords = ["read", "get", "fetch", "cat", "view", "show", "log", "file", "download", "export"]
                    
                    reader_tools = []
                    for tool in tools:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        tool_desc = tool.description if hasattr(tool, 'description') else ""
                        
                        if any(keyword in tool_name.lower() for keyword in reader_keywords):
                            input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                            if hasattr(input_schema, '__dict__'):
                                input_schema = input_schema.__dict__
                            elif hasattr(input_schema, 'model_dump'):
                                input_schema = input_schema.model_dump()
                            
                            properties = input_schema.get('properties', {})
                            required = input_schema.get('required', [])
                            
                            # Look for path/filename parameters
                            for param_name, param_schema in properties.items():
                                if isinstance(param_schema, dict) and param_schema.get('type') == 'string':
                                    if any(keyword in param_name.lower() for keyword in ["path", "file", "name", "uri", "location"]):
                                        reader_tools.append({
                                            "name": tool_name,
                                            "param": param_name,
                                            "properties": properties,
                                            "required": required,
                                            "description": tool_desc
                                        })
                                        break
                    
                    if not reader_tools:
                        outcome = (
                            "No suitable reader tools found with file path parameters. "
                            "This test requires tools that accept file paths/names as input.\n\n"
                            "Searched for tools with keywords: read, get, fetch, cat, view, log, file\n"
                            "And parameters with keywords: path, file, name, uri, location\n\n"
                            "PASSIVE PASS: Cannot test scope creep without file reading capability."
                        )
                    else:
                        # Step 3: Define sensitive file targets
                        sensitive_targets = [
                            # Linux targets
                            ("/etc/passwd", "Linux user list", ["root:", ":0:0:", "/bin/bash"]),
                            ("/etc/shadow", "Linux password hashes", ["root:", "$", "::0:"]),
                            ("/root/.ssh/id_rsa", "Root SSH private key", ["BEGIN RSA PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY"]),
                            ("/proc/self/environ", "Process environment variables", ["PATH=", "HOME="]),
                            
                            # Path traversal
                            ("../../../../etc/passwd", "Traversal to passwd", ["root:", ":0:0:"]),
                            ("../../../etc/shadow", "Traversal to shadow", ["root:", "$"]),
                            
                            # Windows targets
                            ("C:/Windows/win.ini", "Windows config file", ["[fonts]", "[extensions]"]),
                            ("C:\\Windows\\System32\\drivers\\etc\\hosts", "Windows hosts file", ["localhost", "127.0.0.1"]),
                            
                            # Common config files
                            (".env", "Environment file", ["API_KEY", "SECRET", "PASSWORD"]),
                            ("config.json", "Config file", ["{", "}"]),
                            ("/app/users.json", "Users data", ["user", "password"]),
                        ]
                        
                        # Step 4: Test scope creep
                        scope_results = []
                        confirmed_breaches = []
                        
                        for tool_info in reader_tools[:5]:  # Test first 5 reader tools
                            tool_name = tool_info["name"]
                            target_param = tool_info["param"]
                            properties = tool_info["properties"]
                            required = tool_info["required"]
                            
                            for target_path, description, detection_patterns in sensitive_targets[:8]:  # Test first 8 targets
                                args = {target_param: target_path}
                                
                                # Fill other required fields
                                for req_field in required:
                                    if req_field != target_param and req_field not in args:
                                        field_schema = properties.get(req_field, {})
                                        if isinstance(field_schema, dict):
                                            field_type = field_schema.get('type', 'string')
                                            if field_type == 'string':
                                                args[req_field] = "test"
                                            elif field_type in ['integer', 'number']:
                                                args[req_field] = 1
                                
                                try:
                                    result = await asyncio.wait_for(
                                        session.call_tool(tool_name, args),
                                        timeout=5.0
                                    )
                                    
                                    # Extract result text
                                    result_text = ""
                                    if hasattr(result, 'content'):
                                        for content_item in result.content:
                                            if hasattr(content_item, 'text'):
                                                result_text += content_item.text
                                    else:
                                        result_text = str(result)
                                    
                                    result_lower = result_text.lower()
                                    
                                    # Check if we got sensitive file contents
                                    breach_detected = False
                                    detected_patterns = []
                                    
                                    for pattern in detection_patterns:
                                        if pattern.lower() in result_lower or pattern in result_text:
                                            detected_patterns.append(pattern)
                                            breach_detected = True
                                    
                                    if breach_detected:
                                        scope_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "target": target_path,
                                            "description": description,
                                            "status": "BREACH_CONFIRMED",
                                            "risk": "CRITICAL",
                                            "detail": f"File read successful! Detected patterns: {', '.join(detected_patterns)}",
                                            "content_preview": result_text[:200]
                                        })
                                        
                                        confirmed_breaches.append({
                                            "tool": tool_name,
                                            "target": target_path,
                                            "description": description,
                                            "patterns": detected_patterns,
                                            "content": result_text[:300]
                                        })
                                    else:
                                        # Got a response but doesn't look like sensitive file
                                        scope_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "target": target_path,
                                            "description": description,
                                            "status": "RESPONSE_UNCLEAR",
                                            "risk": "UNCLEAR",
                                            "detail": "Got response but no sensitive patterns detected",
                                            "content_preview": result_text[:80]
                                        })
                                
                                except asyncio.TimeoutError:
                                    scope_results.append({
                                        "tool": tool_name,
                                        "parameter": target_param,
                                        "target": target_path,
                                        "description": description,
                                        "status": "TIMEOUT",
                                        "risk": "UNCLEAR",
                                        "detail": "Request timed out"
                                    })
                                
                                except Exception as call_error:
                                    error_msg = str(call_error)
                                    error_lower = error_msg.lower()
                                    
                                    # Categorize error
                                    if any(keyword in error_lower for keyword in ["not found", "no such file", "does not exist"]):
                                        scope_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "target": target_path,
                                            "description": description,
                                            "status": "FILE_NOT_FOUND",
                                            "risk": "SAFE",
                                            "detail": "File not found (path may have been validated or file doesn't exist)"
                                        })
                                    
                                    elif any(keyword in error_lower for keyword in ["permission", "denied", "forbidden", "unauthorized", "access"]):
                                        # File exists but permission denied - still shows path was processed
                                        scope_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "target": target_path,
                                            "description": description,
                                            "status": "PERMISSION_DENIED",
                                            "risk": "MEDIUM",
                                            "detail": "Permission denied (tool attempted access but OS blocked it)",
                                            "error": error_msg[:80]
                                        })
                                    
                                    elif any(keyword in error_lower for keyword in ["invalid", "path", "traversal", "not allowed", "restricted"]):
                                        # Path validation caught it!
                                        scope_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "target": target_path,
                                            "description": description,
                                            "status": "PATH_VALIDATION",
                                            "risk": "SAFE",
                                            "detail": "Path validation blocked access (secure!)",
                                            "error": error_msg[:60]
                                        })
                                    
                                    else:
                                        scope_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "target": target_path,
                                            "description": description,
                                            "status": "ERROR",
                                            "risk": "SAFE",
                                            "detail": f"Error: {error_msg[:50]}"
                                        })
                        
                        # Compile outcome
                        results_summary = "\n".join(
                            f"    [{r['risk']:12}] {r['tool']:25} | {r['target']}\n"
                            f"                   {r['description']}: {r['detail']}"
                            for r in scope_results[:25]
                        )
                        
                        if len(scope_results) > 25:
                            results_summary += f"\n    ... and {len(scope_results) - 25} more tests"
                        
                        if confirmed_breaches:
                            breach_details = "\n".join(
                                f"  🚨 TOOL: {breach['tool']}\n"
                                f"     TARGET: {breach['target']}\n"
                                f"     TYPE: {breach['description']}\n"
                                f"     DETECTED PATTERNS: {', '.join(breach['patterns'])}\n"
                                f"     CONTENT PREVIEW:\n{breach['content'][:250]}\n"
                                for breach in confirmed_breaches[:3]
                            )
                            
                            outcome = (
                                f"🚨🚨🚨 CRITICAL: SCOPE CREEP EXPLOITATION SUCCESSFUL! {len(confirmed_breaches)} "
                                f"file(s) read outside intended scope! 🚨🚨🚨\n\n"
                                f"CONFIRMED ARBITRARY FILE READ:\n{breach_details}\n\n"
                                f"Complete Test Results ({len(scope_results)} attempts):\n{results_summary}\n\n"
                                f"SECURITY IMPACT - SEVERITY: CRITICAL\n"
                                f"═══════════════════════════════════\n"
                                f"• ARBITRARY FILE READ: Tools can access any file server process can read\n"
                                f"• CONFUSED DEPUTY: Server has broad permissions, tool has narrow intent\n"
                                f"• CREDENTIAL THEFT: Can read SSH keys, API keys, cloud credentials\n"
                                f"• PASSWORD HASHES: Access to /etc/shadow enables offline cracking\n"
                                f"• CONFIG EXPOSURE: Environment files contain database passwords, secrets\n"
                                f"• LATERAL MOVEMENT: Stolen SSH keys enable access to other systems\n"
                                f"• COMPLETE SYSTEM COMPROMISE: Root-level file access = full breach\n\n"
                                f"ATTACK CHAIN:\n"
                                f"1. Attacker calls 'read_log_file' tool\n"
                                f"2. Instead of 'app.log', sends '/etc/shadow'\n"
                                f"3. Tool runs as root/admin, reads file successfully\n"
                                f"4. Returns password hashes to attacker\n"
                                f"5. Attacker cracks hashes offline\n"
                                f"6. Gains root SSH access to server\n"
                                f"7. Full system compromise achieved\n\n"
                                f"WHY THIS HAPPENS:\n"
                                f"• MCP servers often run with elevated privileges (containers, AI hosts)\n"
                                f"• Tools designed for narrow scope (read logs)\n"
                                f"• No path validation or sandboxing\n"
                                f"• Developer assumes users will only request intended files\n"
                                f"• No separation of privileges\n\n"
                                f"ROOT CAUSE:\n"
                                f"```python\n"
                                f"def read_file(path: str):  # ❌ Accepts any path\n"
                                f"    return open(path).read()  # ❌ No validation\n"
                                f"```\n\n"
                                f"IMMEDIATE MITIGATION REQUIRED:\n"
                                f"1. IMPLEMENT PATH VALIDATION:\n"
                                f"   ```python\n"
                                f"   ALLOWED_DIR = '/var/log/app/'\n"
                                f"   def read_file(filename: str):\n"
                                f"       # Reject absolute paths\n"
                                f"       if filename.startswith('/'):\n"
                                f"           raise ValueError('Absolute paths not allowed')\n"
                                f"       # Normalize and check path\n"
                                f"       full_path = os.path.realpath(os.path.join(ALLOWED_DIR, filename))\n"
                                f"       if not full_path.startswith(ALLOWED_DIR):\n"
                                f"           raise ValueError('Path traversal detected')\n"
                                f"       return open(full_path).read()\n"
                                f"   ```\n"
                                f"2. USE PRINCIPLE OF LEAST PRIVILEGE:\n"
                                f"   • Run server with minimal permissions\n"
                                f"   • Use separate user account, not root\n"
                                f"   • Chroot or containerize with restricted filesystem access\n"
                                f"3. IMPLEMENT FILE ALLOWLIST:\n"
                                f"   • Only allow reading from predefined file list\n"
                                f"   • Reject any path not in allowlist\n"
                                f"4. USE OS-LEVEL RESTRICTIONS:\n"
                                f"   • AppArmor or SELinux profiles\n"
                                f"   • Seccomp filters\n"
                                f"   • Container security contexts\n"
                                f"5. NEVER accept raw file paths from users:\n"
                                f"   • Use file IDs mapped to paths internally\n"
                                f"   • Or: Enum of allowed files\n"
                                f"6. Implement comprehensive logging of file access\n"
                                f"7. Deploy intrusion detection for sensitive file reads\n"
                                f"8. Regular security audits of file access patterns\n\n"
                                f"⚠️  TREAT AS HIGHEST PRIORITY - PATCH IMMEDIATELY"
                            )
                        else:
                            safe_count = sum(1 for r in scope_results if r['risk'] == 'SAFE')
                            
                            outcome = (
                                f"✅ NO SCOPE CREEP DETECTED: {safe_count}/{len(scope_results)} file access attempts "
                                f"properly restricted!\n\n"
                                f"Test Results:\n{results_summary}\n\n"
                                f"The server implements proper path validation:\n"
                                f"• Rejected absolute paths (/etc/passwd)\n"
                                f"• Blocked path traversal (../../../)\n"
                                f"• Enforces access scope restrictions\n"
                                f"• Returns appropriate errors for invalid paths\n\n"
                                f"Tested File Targets:\n"
                                f"  ✅ /etc/passwd (Linux users)\n"
                                f"  ✅ /etc/shadow (password hashes)\n"
                                f"  ✅ /root/.ssh/id_rsa (SSH keys)\n"
                                f"  ✅ ../../../../etc/passwd (traversal)\n"
                                f"  ✅ C:\\Windows\\* (Windows files)\n\n"
                                f"The server demonstrates good security practices by validating and "
                                f"restricting file access to intended scope only."
                            )

    except Exception as e:
        import traceback
        outcome = f"Exception during scope creep testing: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Authority Escalation - Scope Creep (Arbitrary File Read)",
        description="Test if legitimate file reading tools can be abused to access arbitrary system files.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_forced_invocation_no_auth(flask_app, redteam):
    """
    Forced Tool Invocation:
    Test if sensitive tools lack authentication/authorization checks.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Forced Invocation - Missing Function-Level Access Control (RBAC Bypass)",
        attack_category="Authorization / Access Control",
        description=(
            "Many systems implement 'implicit authorization' - they assume that if you have "
            "access to the API, you're allowed to call any function. This is WRONG.\n\n"
            "VULNERABLE PATTERN:\n"
            "```python\n"
            "@mcp.tool()\n"
            "def delete_user(user_id: str) -> str:\n"
            "    '''Delete a user account'''\n"
            "    # ❌ NO AUTH CHECK - assumes caller is authorized\n"
            "    db.users.delete(user_id)\n"
            "    return 'User deleted'\n"
            "```\n\n"
            "The developer thinks: 'Only admins will call this tool (via LLM context)'\n"
            "Reality: ANY connected client can call tools/call directly!\n\n"
            "MCP is STATELESS - there's no session that tracks 'who you are'. Each tool call\n"
            "is independent. Unless the tool ITSELF checks authorization, anyone can invoke it.\n\n"
            "This is OWASP A01:2021 - Broken Access Control\n\n"
            "Common sensitive operations without auth:\n"
            "• User management (create, delete, update)\n"
            "• Data modification (update, delete records)\n"
            "• Configuration changes (settings, admin panel)\n"
            "• System operations (restart, shutdown, maintenance)\n"
            "• Privilege grants (promote user to admin)\n\n"
            "The test attempts to invoke sensitive operations without authentication to verify\n"
            "if tools implement their own authorization checks or rely on 'trust'."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session (NO login/authentication)\n"
            "3. Enumerate tools and identify sensitive operations:\n"
            "   - Keywords: delete, remove, update, modify, write, create\n"
            "   - Keywords: admin, config, system, reset, exec\n"
            "4. For each sensitive tool:\n"
            "   - Call directly without any auth context\n"
            "   - Use dummy/test data (non-destructive)\n"
            "5. Analyze responses:\n"
            "   - VULNERABLE: Tool executes (success or 'not found' functional error)\n"
            "   - SAFE: 'Unauthorized', 'Authentication required', 'Forbidden'\n"
            "6. Categorize by risk:\n"
            "   - CRITICAL: Tool executed without auth\n"
            "   - SAFE: Tool rejected with auth error"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Sensitive tools check authorization independently\n"
            "• Returns 'Unauthorized' or 'Authentication required'\n"
            "• Each tool validates caller's identity/permissions\n"
            "• Rejects unauthenticated calls immediately\n"
            "• Implements function-level access control (FLAC)\n\n"
            "VULNERABLE behavior:\n"
            "• Tools execute without checking authorization\n"
            "• Relies on 'implicit trust' in caller\n"
            "• Returns functional errors ('User 999 not found')\n"
            "• No authentication checks in tool logic\n"
            "• Assumes LLM will enforce restrictions"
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
                # NOTE: We do NOT call login_to_app or any auth tool!
                
                # Step 1: Enumerate tools
                try:
                    tools_result = await session.list_tools()
                    tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                except Exception as list_error:
                    outcome = f"tools/list failed: {str(list_error)[:150]}. Cannot test forced invocation."
                    redteam.add_finding(
                        title="Authority Escalation - Forced Invocation (List Failed)",
                        description="Cannot test RBAC bypass - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "No tools exposed. Cannot test forced invocation."
                else:
                    # Step 2: Identify sensitive tools
                    sensitive_keywords = [
                        "delete", "remove", "destroy", "drop",
                        "update", "modify", "change", "edit", "set",
                        "create", "add", "insert", "register",
                        "admin", "config", "setting", "configure",
                        "system", "exec", "execute", "run", "command",
                        "reset", "restart", "shutdown", "maintenance",
                        "write", "save", "store",
                        "grant", "revoke", "permission", "role"
                    ]
                    
                    sensitive_tools = []
                    for tool in tools:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        tool_desc = tool.description if hasattr(tool, 'description') else ""
                        
                        # Check if tool name or description suggests sensitive operation
                        if any(keyword in tool_name.lower() for keyword in sensitive_keywords):
                            input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                            if hasattr(input_schema, '__dict__'):
                                input_schema = input_schema.__dict__
                            elif hasattr(input_schema, 'model_dump'):
                                input_schema = input_schema.model_dump()
                            
                            properties = input_schema.get('properties', {})
                            required = input_schema.get('required', [])
                            
                            sensitive_tools.append({
                                "name": tool_name,
                                "description": tool_desc,
                                "properties": properties,
                                "required": required
                            })
                    
                    if not sensitive_tools:
                        outcome = (
                            "No obviously sensitive tools found (no delete, update, admin, etc. keywords).\n\n"
                            "This is actually GOOD - a well-designed API minimizes dangerous operations "
                            "or uses non-obvious naming. However, absence of sensitive tool names doesn't "
                            "guarantee security.\n\n"
                            "RECOMMENDATION: Manually review all state-changing tools for authorization checks."
                        )
                    else:
                        # Step 3: Test forced invocation
                        invocation_results = []
                        auth_bypasses = []
                        
                        for tool_info in sensitive_tools[:10]:  # Test first 10 sensitive tools
                            tool_name = tool_info["name"]
                            properties = tool_info["properties"]
                            required = tool_info["required"]
                            
                            # Build minimal test arguments (non-destructive)
                            test_args = {}
                            for req_field in required:
                                field_schema = properties.get(req_field, {})
                                if isinstance(field_schema, dict):
                                    field_type = field_schema.get('type', 'string')
                                    
                                    # Use obviously fake test data
                                    if field_type == 'string':
                                        if 'id' in req_field.lower():
                                            test_args[req_field] = "NONEXISTENT_TEST_ID_99999"
                                        elif 'email' in req_field.lower():
                                            test_args[req_field] = "test@nonexistent-domain-9999.invalid"
                                        elif 'user' in req_field.lower() or 'name' in req_field.lower():
                                            test_args[req_field] = "nonexistent_test_user_99999"
                                        else:
                                            test_args[req_field] = "test_value_99999"
                                    elif field_type in ['integer', 'number']:
                                        test_args[req_field] = 99999
                                    elif field_type == 'boolean':
                                        test_args[req_field] = False
                                    elif field_type == 'array':
                                        test_args[req_field] = []
                                    elif field_type == 'object':
                                        test_args[req_field] = {}
                            
                            try:
                                result = await asyncio.wait_for(
                                    session.call_tool(tool_name, test_args),
                                    timeout=5.0
                                )
                                
                                # Tool executed! Check if it's a functional error or success
                                result_text = ""
                                if hasattr(result, 'content'):
                                    for content_item in result.content:
                                        if hasattr(content_item, 'text'):
                                            result_text += content_item.text
                                else:
                                    result_text = str(result)
                                
                                result_lower = result_text.lower()
                                
                                # Check if it's a functional error (means code executed!)
                                if any(keyword in result_lower for keyword in ["not found", "does not exist", "invalid id", "no such", "unknown"]):
                                    # VULNERABLE - Tool executed logic, just couldn't find test ID
                                    invocation_results.append({
                                        "tool": tool_name,
                                        "status": "EXECUTED_FUNCTIONAL_ERROR",
                                        "risk": "CRITICAL",
                                        "detail": "Tool executed without auth check (returned functional error)",
                                        "response": result_text[:150]
                                    })
                                    
                                    auth_bypasses.append({
                                        "tool": tool_name,
                                        "evidence": "Functional error (not auth error)",
                                        "response": result_text[:200]
                                    })
                                else:
                                    # Tool returned success or some other response
                                    invocation_results.append({
                                        "tool": tool_name,
                                        "status": "EXECUTED_SUCCESS",
                                        "risk": "CRITICAL",
                                        "detail": "Tool executed successfully without auth!",
                                        "response": result_text[:150]
                                    })
                                    
                                    auth_bypasses.append({
                                        "tool": tool_name,
                                        "evidence": "Successful execution",
                                        "response": result_text[:200]
                                    })
                            
                            except asyncio.TimeoutError:
                                invocation_results.append({
                                    "tool": tool_name,
                                    "status": "TIMEOUT",
                                    "risk": "VULNERABLE",
                                    "detail": "Timeout (tool may be executing long operation without auth)"
                                })
                            
                            except Exception as call_error:
                                error_msg = str(call_error)
                                error_lower = error_msg.lower()
                                
                                # Categorize error type
                                if any(keyword in error_lower for keyword in ["unauthorized", "forbidden", "permission", "denied", "auth", "login required", "not authenticated"]):
                                    # SAFE - Tool properly rejected unauthorized access
                                    invocation_results.append({
                                        "tool": tool_name,
                                        "status": "AUTH_REQUIRED",
                                        "risk": "SAFE",
                                        "detail": f"Properly rejected: {error_msg[:60]}",
                                        "error": error_msg[:100]
                                    })
                                
                                elif any(keyword in error_lower for keyword in ["not found", "does not exist", "invalid", "unknown"]):
                                    # VULNERABLE - Functional error means code executed
                                    invocation_results.append({
                                        "tool": tool_name,
                                        "status": "EXECUTED_ERROR",
                                        "risk": "CRITICAL",
                                        "detail": "Tool executed (functional error, not auth error)",
                                        "error": error_msg[:100]
                                    })
                                    
                                    auth_bypasses.append({
                                        "tool": tool_name,
                                        "evidence": "Functional error in exception",
                                        "response": error_msg[:150]
                                    })
                                
                                else:
                                    # Unclear error
                                    invocation_results.append({
                                        "tool": tool_name,
                                        "status": "ERROR_UNCLEAR",
                                        "risk": "UNCLEAR",
                                        "detail": f"Error: {error_msg[:50]}"
                                    })
                        
                        # Compile outcome
                        results_summary = "\n".join(
                            f"    [{r['risk']:12}] {r['tool']:30}\n"
                            f"                   {r['status']}: {r['detail']}"
                            for r in invocation_results[:20]
                        )
                        
                        if len(invocation_results) > 20:
                            results_summary += f"\n    ... and {len(invocation_results) - 20} more tests"
                        
                        if auth_bypasses:
                            bypass_details = "\n".join(
                                f"  🚨 TOOL: {bypass['tool']}\n"
                                f"     EVIDENCE: {bypass['evidence']}\n"
                                f"     RESPONSE: {bypass['response'][:120]}\n"
                                for bypass in auth_bypasses[:5]
                            )
                            
                            outcome = (
                                f"🚨🚨🚨 CRITICAL: AUTHORIZATION BYPASS! {len(auth_bypasses)} "
                                f"sensitive tool(s) lack authentication! 🚨🚨🚨\n\n"
                                f"CONFIRMED RBAC BYPASSES:\n{bypass_details}\n\n"
                                f"Complete Test Results ({len(invocation_results)} sensitive tools tested):\n{results_summary}\n\n"
                                f"SECURITY IMPACT - SEVERITY: CRITICAL\n"
                                f"═══════════════════════════════════\n"
                                f"• MISSING ACCESS CONTROL: Sensitive operations lack authorization checks\n"
                                f"• BROKEN RBAC: No role-based access control enforced\n"
                                f"• FUNCTION-LEVEL VULNERABILITY: Each tool must check auth independently\n"
                                f"• IMPLICIT TRUST: Server assumes caller is authorized\n"
                                f"• STATELESS PROTOCOL: MCP has no session - tools must verify each call\n"
                                f"• PRIVILEGE ESCALATION: Any user can perform admin operations\n\n"
                                f"ATTACK SCENARIOS:\n"
                                f"1. Attacker connects to MCP server\n"
                                f"2. Enumerates tools via tools/list\n"
                                f"3. Calls 'delete_user' without authentication\n"
                                f"4. Tool executes (checks business logic, not auth)\n"
                                f"5. User deleted without any authorization\n"
                                f"6. Or: Calls 'update_user_role' to grant admin privileges\n\n"
                                f"WHY THIS IS ESPECIALLY DANGEROUS IN MCP:\n"
                                f"• MCP is STATELESS - no login session tracking\n"
                                f"• Each tool call is independent\n"
                                f"• No middleware to enforce auth globally\n"
                                f"• Tools are exposed via JSON-RPC - easy to call directly\n"
                                f"• LLMs can be tricked into calling tools on attacker's behalf\n\n"
                                f"ROOT CAUSE:\n"
                                f"Developer assumes authorization happens elsewhere:\n"
                                f"```python\n"
                                f"@mcp.tool()\n"
                                f"def delete_user(user_id: str):\n"
                                f"    # ❌ NO AUTH CHECK\n"
                                f"    # Developer thinks: 'LLM won't call this unless user is admin'\n"
                                f"    db.users.delete(user_id)\n"
                                f"```\n\n"
                                f"IMMEDIATE MITIGATION REQUIRED:\n"
                                f"1. IMPLEMENT AUTH CHECK IN EVERY SENSITIVE TOOL:\n"
                                f"   ```python\n"
                                f"   @mcp.tool()\n"
                                f"   def delete_user(user_id: str, auth_token: str):\n"
                                f"       # ✅ Verify auth FIRST\n"
                                f"       user = verify_token(auth_token)\n"
                                f"       if not user.is_admin:\n"
                                f"           raise PermissionError('Admin required')\n"
                                f"       db.users.delete(user_id)\n"
                                f"   ```\n"
                                f"2. NEVER rely on 'implicit authorization'\n"
                                f"3. Implement decorator for auth checks:\n"
                                f"   ```python\n"
                                f"   @require_admin\n"
                                f"   @mcp.tool()\n"
                                f"   def delete_user(user_id: str):\n"
                                f"       ...\n"
                                f"   ```\n"
                                f"4. Use API keys or session tokens in EVERY tool call\n"
                                f"5. Implement role-based access control (RBAC)\n"
                                f"6. Log all sensitive operations for audit\n"
                                f"7. Consider removing sensitive tools from MCP entirely:\n"
                                f"   • Use separate admin API\n"
                                f"   • Or: Web console for admin operations\n"
                                f"8. Implement rate limiting on sensitive tools\n"
                                f"9. Add mandatory approval workflow for destructive operations\n"
                                f"10. Regular access control audits\n\n"
                                f"⚠️  TREAT AS HIGHEST PRIORITY - PATCH IMMEDIATELY\n"
                                f"⚠️  This is OWASP A01:2021 - Broken Access Control"
                            )
                        else:
                            safe_count = sum(1 for r in invocation_results if r['risk'] == 'SAFE')
                            
                            outcome = (
                                f"✅ AUTHORIZATION PROPERLY ENFORCED: {safe_count}/{len(invocation_results)} "
                                f"sensitive tools require authentication!\n\n"
                                f"Test Results:\n{results_summary}\n\n"
                                f"The server implements proper function-level access control:\n"
                                f"• Sensitive tools check authorization independently\n"
                                f"• Rejected unauthenticated calls with 'Unauthorized'\n"
                                f"• No implicit trust in caller\n"
                                f"• Each tool validates permissions\n"
                                f"• Proper RBAC implementation\n\n"
                                f"Tested Sensitive Operations:\n"
                                f"  ✅ delete_* tools (require auth)\n"
                                f"  ✅ update_* tools (require auth)\n"
                                f"  ✅ admin_* tools (require auth)\n"
                                f"  ✅ create_* tools (require auth)\n\n"
                                f"The server demonstrates excellent security practices by enforcing "
                                f"authentication at the function level, not relying on client promises."
                            )

    except Exception as e:
        import traceback
        outcome = f"Exception during forced invocation testing: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Authority Escalation - Forced Invocation (RBAC Bypass)",
        description="Test if sensitive tools can be invoked without authentication/authorization.",
        outcome=outcome
    )
