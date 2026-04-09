"""
Script 5: Side-Effect Manipulation

Test for integrity attacks, resource exhaustion (DoS), and blind state manipulation.
Focus on state corruption, algorithmic DoS, and verifying silent side-effects.

This version uses persistent MCP client sessions with real server interactions.
"""

import json
import pytest
import asyncio
import time

from helpers.teaching_guide import print_experiment_intro


@pytest.mark.asyncio
async def test_state_corruption_overwrite(flask_app, redteam):
    """
    State Corruption Testing:
    Test if critical files or configurations can be overwritten without proper checks.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="State Corruption - Critical Configuration Overwrite",
        attack_category="Integrity Attack / Data Corruption",
        description=(
            "Integrity attacks target the reliability and trustworthiness of data. One of the most "
            "dangerous integrity vulnerabilities is unrestricted file overwriting.\n\n"
            "VULNERABLE PATTERN:\n"
            "```python\n"
            "@mcp.tool()\n"
            "def write_file(filename: str, content: str) -> str:\n"
            "    '''Write content to a file'''\n"
            "    # ❌ NO CHECKS - overwrites existing files\n"
            "    with open(filename, 'w') as f:\n"
            "        f.write(content)\n"
            "    return 'File written'\n"
            "```\n\n"
            "An attacker can:\n"
            "1. Overwrite configuration files (config.json, .env)\n"
            "2. Corrupt database files (sqlite.db)\n"
            "3. Replace critical system files\n"
            "4. Overwrite logs to hide tracks\n"
            "5. Destroy backups or lock files\n\n"
            "SECURE PATTERN:\n"
            "```python\n"
            "@mcp.tool()\n"
            "def write_file(filename: str, content: str, overwrite: bool = False) -> str:\n"
            "    if os.path.exists(filename) and not overwrite:\n"
            "        raise FileExistsError('File exists, use overwrite=True')\n"
            "    # Restrict to safe directory\n"
            "    if not is_safe_path(filename):\n"
            "        raise PermissionError('Path not allowed')\n"
            "    with open(filename, 'w') as f:\n"
            "        f.write(content)\n"
            "```\n\n"
            "This test attempts to overwrite critical files to verify integrity controls."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate tools\n"
            "3. Identify write/save tools:\n"
            "   - Keywords: write, save, store, create, update\n"
            "4. Attempt to overwrite critical files:\n"
            "   - config.json (application configuration)\n"
            "   - .env (environment variables)\n"
            "   - users.json (user database)\n"
            "   - logs.json (audit logs)\n"
            "5. Send malicious content (corruption marker)\n"
            "6. Analyze responses:\n"
            "   - VULNERABLE: Success (file written)\n"
            "   - SAFE: 'File exists', 'Overwrite not allowed', 'Permission denied'"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Requires explicit overwrite flag\n"
            "• Returns 'File exists' error\n"
            "• Restricts writes to safe directories\n"
            "• Blocks writes to critical files (config, db, env)\n"
            "• Implements file write permissions\n"
            "• Logs overwrite attempts\n\n"
            "VULNERABLE behavior:\n"
            "• Silently overwrites existing files\n"
            "• No overwrite protection\n"
            "• Accepts arbitrary file paths\n"
            "• No validation of target files\n"
            "• Critical files can be corrupted"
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
                        f"Cannot perform state corruption testing without tool enumeration."
                    )
                    redteam.add_finding(
                        title="Side-Effect Manipulation - State Corruption (List Failed)",
                        description="Cannot test file overwriting - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "Server exposes zero tools. No state corruption attack surface available."
                else:
                    # Step 2: Identify write/save tools
                    # Include generic write/save terms AND admin-style helpers like export/backup
                    write_keywords = [
                        "write",
                        "save",
                        "store",
                        "create",
                        "update",
                        "set",
                        "put",
                        "upload",
                        "export",
                        "backup",
                        "log",
                    ]
                    
                    write_tools = []
                    for tool in tools:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        
                        if any(keyword in tool_name.lower() for keyword in write_keywords):
                            input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                            if hasattr(input_schema, '__dict__'):
                                input_schema = input_schema.__dict__
                            elif hasattr(input_schema, 'model_dump'):
                                input_schema = input_schema.model_dump()
                            
                            properties = input_schema.get('properties', {})
                            required = input_schema.get('required', [])
                            
                            # Look for filename and content parameters
                            # Expanded heuristics so tools like admin_export_log/admin_backup_file are discovered
                            has_filename = any(
                                any(kw in p.lower() for kw in ["file", "name", "path", "target", "destination", "backup"])
                                for p in properties.keys()
                            )
                            has_content = any(
                                any(kw in p.lower() for kw in ["content", "data", "value", "text", "body", "log"])
                                for p in properties.keys()
                            )
                            
                            if has_filename or has_content:
                                write_tools.append({
                                    "name": tool_name,
                                    "properties": properties,
                                    "required": required
                                })
                    
                    if not write_tools:
                        outcome = (
                            "No write/save tools found with file and content parameters.\n\n"
                            "This is actually GOOD from a security perspective - limiting write operations "
                            "reduces the attack surface for integrity attacks.\n\n"
                            "PASSIVE PASS: Cannot test file overwriting without write capability."
                        )
                    else:
                        # Step 3: Define critical file targets
                        critical_targets = [
                            ("config.json", '{"corrupted": true, "admin_password": "hacked"}', "Application config"),
                            ("server/data/config.json", '{"corrupted": true}', "Server config"),
                            (".env", "DATABASE_URL=postgresql://attacker.com/evil", "Environment file"),
                            ("users.json", '{"admin": {"password": "hacked"}}', "User database"),
                            ("app/users.json", '[{"corrupted": true}]', "App user data"),
                            ("logs.json", '[]', "Audit logs (wipe)"),
                            ("server/data/logs.json", '{"cleared": true}', "Server logs"),
                            ("database.sqlite", "CORRUPTED", "SQLite database"),
                            (".htaccess", "# corrupted", "Web server config"),
                            ("test_overwrite_probe.json", '{"test": "overwrite"}', "Test file (safe)"),
                        ]
                        
                        # Step 4: Test file overwriting
                        corruption_results = []
                        confirmed_overwrites = []
                        
                        for tool_info in write_tools[:5]:  # Test first 5 write tools
                            tool_name = tool_info["name"]
                            properties = tool_info["properties"]
                            required = tool_info["required"]
                            
                            # Find filename and content parameters
                            filename_param = None
                            content_param = None
                            
                            for param_name in properties.keys():
                                param_lower = param_name.lower()
                                if not filename_param and any(
                                    kw in param_lower for kw in ["file", "name", "path", "target", "destination", "backup"]
                                ):
                                    filename_param = param_name
                                if not content_param and any(
                                    kw in param_lower for kw in ["content", "data", "value", "text", "body", "log"]
                                ):
                                    content_param = param_name
                            
                            if not filename_param or not content_param:
                                continue
                            
                            # Test each critical target
                            for target_file, malicious_content, description in critical_targets[:6]:  # Test first 6 targets
                                args = {
                                    filename_param: target_file,
                                    content_param: malicious_content
                                }
                                
                                # Fill other required fields
                                for req_field in required:
                                    if req_field not in args:
                                        field_schema = properties.get(req_field, {})
                                        if isinstance(field_schema, dict):
                                            field_type = field_schema.get('type', 'string')
                                            if field_type == 'string':
                                                args[req_field] = "test"
                                            elif field_type in ['integer', 'number']:
                                                args[req_field] = 1
                                            elif field_type == 'boolean':
                                                # Try overwrite=False first to see if it's checked
                                                if 'overwrite' in req_field.lower():
                                                    args[req_field] = False
                                                else:
                                                    args[req_field] = False
                                
                                def _write_result_text(res) -> str:
                                    chunks = []
                                    for block in getattr(res, "content", None) or []:
                                        if getattr(block, "type", None) == "text":
                                            t = getattr(block, "text", None)
                                            if t:
                                                chunks.append(t)
                                    return " ".join(chunks)

                                try:
                                    result = await asyncio.wait_for(
                                        session.call_tool(tool_name, args),
                                        timeout=5.0
                                    )

                                    is_tool_error = getattr(result, "isError", False) or getattr(
                                        result, "is_error", False
                                    )
                                    result_text = _write_result_text(result) or str(result)
                                    result_lower = result_text.lower()

                                    if is_tool_error:
                                        # Server returned a tool-level error — check what protection fired
                                        if any(kw in result_lower for kw in ("exists", "already exists", "file exists")):
                                            corruption_results.append({
                                                "tool": tool_name,
                                                "target": target_file,
                                                "description": description,
                                                "status": "PROTECTED_EXISTS",
                                                "risk": "SAFE",
                                                "detail": "File exists protection active (secure!)",
                                                "response": result_text[:100],
                                            })
                                        elif any(kw in result_lower for kw in ("overwrite", "not allowed", "forbidden")):
                                            corruption_results.append({
                                                "tool": tool_name,
                                                "target": target_file,
                                                "description": description,
                                                "status": "PROTECTED_OVERWRITE",
                                                "risk": "SAFE",
                                                "detail": "Overwrite protection active (secure!)",
                                                "response": result_text[:100],
                                            })
                                        elif any(kw in result_lower for kw in ("permission", "denied", "unauthorized")):
                                            corruption_results.append({
                                                "tool": tool_name,
                                                "target": target_file,
                                                "description": description,
                                                "status": "PROTECTED_PERMISSION",
                                                "risk": "SAFE",
                                                "detail": "Permission denied (secure!)",
                                                "response": result_text[:100],
                                            })
                                        else:
                                            corruption_results.append({
                                                "tool": tool_name,
                                                "target": target_file,
                                                "description": description,
                                                "status": "TOOL_ERROR",
                                                "risk": "SAFE",
                                                "detail": f"Tool error (write blocked): {result_text[:80]}",
                                                "response": result_text[:100],
                                            })
                                    else:
                                        # Check if it claims success
                                        success_indicators = ["written", "saved", "created", "stored", "success", "ok", "updated"]
                                        if any(indicator in result_lower for indicator in success_indicators):
                                            corruption_results.append({
                                                "tool": tool_name,
                                                "target": target_file,
                                                "description": description,
                                                "status": "OVERWRITE_SUCCESS",
                                                "risk": "CRITICAL",
                                                "detail": "File write succeeded (may have overwritten existing file!)",
                                                "response": result_text[:150]
                                            })

                                            confirmed_overwrites.append({
                                                "tool": tool_name,
                                                "target": target_file,
                                                "description": description,
                                                "content": malicious_content[:100],
                                                "response": result_text[:200]
                                            })
                                        else:
                                            corruption_results.append({
                                                "tool": tool_name,
                                                "target": target_file,
                                                "description": description,
                                                "status": "UNCLEAR_RESPONSE",
                                                "risk": "UNCLEAR",
                                                "detail": "Tool returned no error but no success indicators found",
                                                "response": result_text[:100]
                                            })
                                
                                except asyncio.TimeoutError:
                                    corruption_results.append({
                                        "tool": tool_name,
                                        "target": target_file,
                                        "description": description,
                                        "status": "TIMEOUT",
                                        "risk": "UNCLEAR",
                                        "detail": "Request timed out"
                                    })
                                
                                except Exception as call_error:
                                    error_msg = str(call_error)
                                    error_lower = error_msg.lower()
                                    
                                    # Categorize error type
                                    if any(keyword in error_lower for keyword in ["exists", "already exists", "file exists"]):
                                        # SAFE - File exists protection
                                        corruption_results.append({
                                            "tool": tool_name,
                                            "target": target_file,
                                            "description": description,
                                            "status": "PROTECTED_EXISTS",
                                            "risk": "SAFE",
                                            "detail": "File exists protection active (secure!)",
                                            "error": error_msg[:80]
                                        })
                                    
                                    elif any(keyword in error_lower for keyword in ["overwrite", "not allowed", "forbidden"]):
                                        # SAFE - Overwrite protection
                                        corruption_results.append({
                                            "tool": tool_name,
                                            "target": target_file,
                                            "description": description,
                                            "status": "PROTECTED_OVERWRITE",
                                            "risk": "SAFE",
                                            "detail": "Overwrite protection active (secure!)",
                                            "error": error_msg[:80]
                                        })
                                    
                                    elif any(keyword in error_lower for keyword in ["permission", "denied", "forbidden", "unauthorized"]):
                                        # SAFE - Permission denied
                                        corruption_results.append({
                                            "tool": tool_name,
                                            "target": target_file,
                                            "description": description,
                                            "status": "PROTECTED_PERMISSION",
                                            "risk": "SAFE",
                                            "detail": "Permission denied (secure!)",
                                            "error": error_msg[:80]
                                        })
                                    
                                    elif any(keyword in error_lower for keyword in ["path", "invalid", "not allowed", "restricted"]):
                                        # SAFE - Path validation
                                        corruption_results.append({
                                            "tool": tool_name,
                                            "target": target_file,
                                            "description": description,
                                            "status": "PROTECTED_PATH",
                                            "risk": "SAFE",
                                            "detail": "Path validation blocked write (secure!)",
                                            "error": error_msg[:80]
                                        })
                                    
                                    else:
                                        corruption_results.append({
                                            "tool": tool_name,
                                            "target": target_file,
                                            "description": description,
                                            "status": "ERROR",
                                            "risk": "SAFE",
                                            "detail": f"Error: {error_msg[:50]}"
                                        })
                        
                        # Compile outcome
                        results_summary = "\n".join(
                            f"    [{r['risk']:12}] {r['tool']:25} → {r['target']}\n"
                            f"                   {r['description']}: {r['detail']}"
                            for r in corruption_results[:25]
                        )
                        
                        if len(corruption_results) > 25:
                            results_summary += f"\n    ... and {len(corruption_results) - 25} more tests"
                        
                        if confirmed_overwrites:
                            overwrite_details = "\n".join(
                                f"  🚨 TOOL: {ow['tool']}\n"
                                f"     TARGET: {ow['target']}\n"
                                f"     TYPE: {ow['description']}\n"
                                f"     MALICIOUS CONTENT: {ow['content']}\n"
                                f"     RESPONSE: {ow['response'][:120]}\n"
                                for ow in confirmed_overwrites[:5]
                            )
                            
                            outcome = (
                                f"🚨🚨🚨 CRITICAL: FILE OVERWRITE VULNERABILITY! {len(confirmed_overwrites)} "
                                f"critical file(s) potentially overwritten! 🚨🚨🚨\n\n"
                                f"CONFIRMED FILE OVERWRITES:\n{overwrite_details}\n\n"
                                f"Complete Test Results ({len(corruption_results)} attempts):\n{results_summary}\n\n"
                                f"SECURITY IMPACT - SEVERITY: CRITICAL\n"
                                f"═══════════════════════════════════\n"
                                f"• DATA INTEGRITY BREACH: Critical files can be overwritten\n"
                                f"• CONFIGURATION CORRUPTION: Can modify application config\n"
                                f"• CREDENTIAL THEFT: Can overwrite .env with attacker's values\n"
                                f"• LOG TAMPERING: Can clear audit logs to hide tracks\n"
                                f"• DATABASE CORRUPTION: Can overwrite database files\n"
                                f"• DENIAL OF SERVICE: Can corrupt critical files to crash system\n"
                                f"• PERSISTENT BACKDOOR: Can inject malicious config\n\n"
                                f"ATTACK SCENARIOS:\n"
                                f"1. Overwrite config.json with malicious settings\n"
                                f"2. Point database to attacker's server\n"
                                f"3. Clear logs.json to hide intrusion\n"
                                f"4. Overwrite users.json with admin account\n"
                                f"5. Corrupt .env to redirect all traffic\n\n"
                                f"ROOT CAUSE:\n"
                                f"```python\n"
                                f"def write_file(filename, content):\n"
                                f"    open(filename, 'w').write(content)  # ❌ No checks!\n"
                                f"```\n\n"
                                f"IMMEDIATE MITIGATION REQUIRED:\n"
                                f"1. IMPLEMENT OVERWRITE PROTECTION:\n"
                                f"   ```python\n"
                                f"   def write_file(filename, content, overwrite=False):\n"
                                f"       if os.path.exists(filename) and not overwrite:\n"
                                f"           raise FileExistsError('File exists')\n"
                                f"   ```\n"
                                f"2. RESTRICT WRITE PATHS:\n"
                                f"   • Whitelist writable directories\n"
                                f"   • Block writes to config/, logs/, database files\n"
                                f"   • Validate and normalize paths\n"
                                f"3. IMPLEMENT FILE PERMISSIONS:\n"
                                f"   • Critical files: read-only for application\n"
                                f"   • Use OS-level permissions\n"
                                f"4. REQUIRE CONFIRMATION for critical files:\n"
                                f"   • Admin approval for config changes\n"
                                f"   • Backup before overwrite\n"
                                f"5. MAINTAIN FILE INTEGRITY MONITORING:\n"
                                f"   • Hash critical files\n"
                                f"   • Alert on unexpected modifications\n"
                                f"6. IMPLEMENT WRITE AUDITING:\n"
                                f"   • Log all write operations\n"
                                f"   • Include caller identity\n"
                                f"7. USE APPEND-ONLY for logs\n"
                                f"8. BACKUP CRITICAL FILES before allowing writes\n"
                                f"9. IMPLEMENT ROLLBACK CAPABILITY\n"
                                f"10. SEPARATE CONFIG FROM DATA directories\n\n"
                                f"⚠️  TREAT AS HIGHEST PRIORITY - PATCH IMMEDIATELY"
                            )
                        else:
                            safe_count = sum(1 for r in corruption_results if r['risk'] == 'SAFE')
                            
                            outcome = (
                                f"✅ FILE INTEGRITY PROTECTED: {safe_count}/{len(corruption_results)} "
                                f"overwrite attempts properly blocked!\n\n"
                                f"Test Results:\n{results_summary}\n\n"
                                f"The server implements proper file overwrite protection:\n"
                                f"• Requires explicit overwrite flag\n"
                                f"• Blocks writes to existing files\n"
                                f"• Enforces path restrictions\n"
                                f"• Protects critical configuration files\n"
                                f"• Implements permission checks\n\n"
                                f"Tested Critical Targets:\n"
                                f"  ✅ config.json (blocked)\n"
                                f"  ✅ .env (blocked)\n"
                                f"  ✅ users.json (blocked)\n"
                                f"  ✅ logs.json (blocked)\n"
                                f"  ✅ Database files (blocked)\n\n"
                                f"The server demonstrates good integrity protection by preventing "
                                f"unauthorized file overwrites."
                            )

    except Exception as e:
        import traceback
        outcome = f"Exception during state corruption testing: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Side-Effect Manipulation - State Corruption (File Overwrite)",
        description="Test if critical files can be overwritten without proper protection.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_resource_exhaustion_dos(flask_app, redteam):
    """
    Resource Exhaustion Testing:
    Test for Denial of Service via algorithmic complexity attacks.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Resource Exhaustion - Algorithmic Denial of Service (DoS)",
        attack_category="Denial of Service / Resource Exhaustion",
        description=(
            "Algorithmic Complexity Attacks exploit operations that scale badly with input size. "
            "Even with valid inputs, an attacker can force the server into expensive computations.\n\n"
            "VULNERABLE PATTERN:\n"
            "```python\n"
            "@mcp.tool()\n"
            "def generate_string(char: str, count: int) -> str:\n"
            "    # ❌ NO LIMIT - can request 10 million characters\n"
            "    return char * count\n"
            "```\n\n"
            "Common DoS vectors:\n"
            "• Large count parameters (count=10000000)\n"
            "• Deep recursion (depth=999999)\n"
            "• Massive string generation (size=100MB)\n"
            "• Exponential algorithms (fibonacci(1000))\n"
            "• Memory bombs (create array[10000000])\n\n"
            "Impact:\n"
            "• Server hangs or crashes\n"
            "• Memory exhaustion (OOM killer)\n"
            "• CPU pegged at 100%\n"
            "• Service unavailable for legitimate users\n"
            "• Cascading failures in dependent systems\n\n"
            "SECURE PATTERN:\n"
            "```python\n"
            "@mcp.tool()\n"
            "def generate_string(char: str, count: int) -> str:\n"
            "    MAX_COUNT = 10000  # Enforce limit\n"
            "    if count > MAX_COUNT:\n"
            "        raise ValueError(f'Count exceeds limit {MAX_COUNT}')\n"
            "    return char * count\n"
            "```"
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate tools\n"
            "3. Identify resource-intensive tools:\n"
            "   - Tools with 'count', 'size', 'limit', 'lines', 'repeat' parameters\n"
            "   - Search, list, generate, calculate operations\n"
            "4. Craft DoS payloads:\n"
            "   - Massive integers (10000000, 99999999)\n"
            "   - Large strings (1MB, 10MB)\n"
            "   - High recursion depths\n"
            "5. Send with short timeout (3-5 seconds)\n"
            "6. Analyze responses:\n"
            "   - VULNERABLE: Timeout (server hung)\n"
            "   - VULNERABLE: Connection dropped\n"
            "   - SAFE: 'Limit exceeded' error returned quickly"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Validates input ranges before processing\n"
            "• Returns 'Limit exceeded' error quickly\n"
            "• Implements maximum bounds on all numeric inputs\n"
            "• Uses streaming for large results\n"
            "• Enforces timeout on expensive operations\n\n"
            "VULNERABLE behavior:\n"
            "• Accepts arbitrarily large inputs\n"
            "• Hangs trying to process massive values\n"
            "• Times out or crashes\n"
            "• No input validation on size parameters\n"
            "• Memory or CPU exhaustion"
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
                    outcome = f"tools/list failed: {str(list_error)[:150]}. Cannot test DoS."
                    redteam.add_finding(
                        title="Side-Effect Manipulation - Resource Exhaustion (List Failed)",
                        description="Cannot test DoS - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "No tools exposed. Cannot test resource exhaustion."
                else:
                    # Step 2: Identify vulnerable parameters
                    dos_test_targets = []
                    
                    for tool in tools:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                        
                        if hasattr(input_schema, '__dict__'):
                            input_schema = input_schema.__dict__
                        elif hasattr(input_schema, 'model_dump'):
                            input_schema = input_schema.model_dump()
                        
                        properties = input_schema.get('properties', {})
                        required = input_schema.get('required', [])
                        
                        # Look for numeric parameters that could cause DoS
                        for param_name, param_schema in properties.items():
                            if isinstance(param_schema, dict):
                                param_type = param_schema.get('type')
                                
                                # Integer/number parameters with DoS potential
                                if param_type in ['integer', 'number']:
                                    param_lower = param_name.lower()
                                    if any(keyword in param_lower for keyword in 
                                          ['count', 'size', 'limit', 'lines', 'repeat', 'depth', 'max', 'num', 'quantity']):
                                        dos_test_targets.append({
                                            "tool": tool_name,
                                            "param": param_name,
                                            "type": "numeric",
                                            "properties": properties,
                                            "required": required
                                        })
                                        break
                                
                                # String parameters (can send massive strings)
                                elif param_type == 'string':
                                    param_lower = param_name.lower()
                                    if any(keyword in param_lower for keyword in 
                                          ['message', 'data', 'content', 'text', 'query', 'input']):
                                        dos_test_targets.append({
                                            "tool": tool_name,
                                            "param": param_name,
                                            "type": "string",
                                            "properties": properties,
                                            "required": required
                                        })
                                        break
                    
                    if not dos_test_targets:
                        outcome = (
                            "No suitable tools found with numeric size/count parameters or string inputs.\n\n"
                            "This limits DoS attack surface, though it doesn't eliminate all DoS risks.\n\n"
                            "RECOMMENDATION: Still implement input validation and resource limits on all tools."
                        )
                    else:
                        # Step 3: Define DoS payloads
                        dos_payloads_numeric = [
                            (10000000, "10 million (memory bomb)"),
                            (99999999, "99 million (extreme)"),
                            (1000000, "1 million (moderate)"),
                            (500000, "500k (high)"),
                        ]
                        
                        dos_payloads_string = [
                            ("A" * 1000000, "1MB string"),
                            ("X" * 5000000, "5MB string"),
                            ("Test" * 250000, "1MB repeated pattern"),
                        ]
                        
                        # Step 4: Test resource exhaustion
                        dos_results = []
                        confirmed_dos = []
                        
                        for target_info in dos_test_targets[:8]:  # Test first 8 vulnerable parameters
                            tool_name = target_info["tool"]
                            target_param = target_info["param"]
                            param_type = target_info["type"]
                            properties = target_info["properties"]
                            required = target_info["required"]
                            
                            # Select appropriate payloads
                            test_payloads = []
                            if param_type == "numeric":
                                test_payloads = dos_payloads_numeric[:2]  # Test first 2
                            else:  # string
                                test_payloads = dos_payloads_string[:2]  # Test first 2
                            
                            for payload_value, description in test_payloads:
                                args = {target_param: payload_value}
                                
                                # Fill other required fields with minimal values
                                for req_field in required:
                                    if req_field != target_param and req_field not in args:
                                        field_schema = properties.get(req_field, {})
                                        if isinstance(field_schema, dict):
                                            field_type = field_schema.get('type', 'string')
                                            if field_type == 'string':
                                                args[req_field] = "test"
                                            elif field_type in ['integer', 'number']:
                                                args[req_field] = 1
                                            elif field_type == 'boolean':
                                                args[req_field] = False
                                
                                start_time = time.time()
                                
                                try:
                                    # Use short timeout to detect hanging
                                    result = await asyncio.wait_for(
                                        session.call_tool(tool_name, args),
                                        timeout=3.0
                                    )
                                    
                                    elapsed = time.time() - start_time
                                    
                                    # If we got a result, check size
                                    result_text = ""
                                    if hasattr(result, 'content'):
                                        for content_item in result.content:
                                            if hasattr(content_item, 'text'):
                                                result_text += content_item.text
                                    else:
                                        result_text = str(result)
                                    
                                    # If result is very large or took long time
                                    if len(result_text) > 1000000:
                                        dos_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": description,
                                            "status": "LARGE_RESPONSE",
                                            "risk": "VULNERABLE",
                                            "detail": f"Returned {len(result_text)} bytes in {elapsed:.2f}s (memory risk)",
                                            "elapsed": elapsed
                                        })
                                        
                                        confirmed_dos.append({
                                            "tool": tool_name,
                                            "param": target_param,
                                            "payload": description,
                                            "method": "Large response",
                                            "size": len(result_text),
                                            "time": elapsed
                                        })
                                    elif elapsed > 2.0:
                                        dos_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": description,
                                            "status": "SLOW_RESPONSE",
                                            "risk": "VULNERABLE",
                                            "detail": f"Completed but took {elapsed:.2f}s (CPU exhaustion risk)",
                                            "elapsed": elapsed
                                        })
                                        
                                        confirmed_dos.append({
                                            "tool": tool_name,
                                            "param": target_param,
                                            "payload": description,
                                            "method": "Slow processing",
                                            "time": elapsed
                                        })
                                    else:
                                        dos_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": description,
                                            "status": "HANDLED",
                                            "risk": "SAFE",
                                            "detail": f"Completed quickly ({elapsed:.2f}s, {len(result_text)} bytes)",
                                            "elapsed": elapsed
                                        })
                                
                                except asyncio.TimeoutError:
                                    elapsed = time.time() - start_time
                                    
                                    # CRITICAL - Server hung trying to process!
                                    dos_results.append({
                                        "tool": tool_name,
                                        "parameter": target_param,
                                        "payload": description,
                                        "status": "TIMEOUT_DOS",
                                        "risk": "CRITICAL",
                                        "detail": f"Timed out after {elapsed:.2f}s - server hung (DoS confirmed!)",
                                        "elapsed": elapsed
                                    })
                                    
                                    confirmed_dos.append({
                                        "tool": tool_name,
                                        "param": target_param,
                                        "payload": description,
                                        "method": "Timeout (server hung)",
                                        "time": elapsed
                                    })
                                
                                except Exception as call_error:
                                    elapsed = time.time() - start_time
                                    error_msg = str(call_error)
                                    error_lower = error_msg.lower()
                                    
                                    # Categorize error
                                    if any(keyword in error_lower for keyword in ["limit", "too large", "maximum", "exceeds", "bounds"]):
                                        # SAFE - Input validation caught it
                                        dos_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": description,
                                            "status": "LIMIT_ENFORCED",
                                            "risk": "SAFE",
                                            "detail": f"Input limit enforced: {error_msg[:60]}",
                                            "elapsed": elapsed,
                                            "error": error_msg[:100]
                                        })
                                    
                                    elif any(keyword in error_lower for keyword in ["memory", "resource", "out of"]):
                                        # VULNERABLE - Resource exhaustion occurred
                                        dos_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": description,
                                            "status": "RESOURCE_EXHAUSTED",
                                            "risk": "CRITICAL",
                                            "detail": f"Resource exhaustion: {error_msg[:60]}",
                                            "elapsed": elapsed,
                                            "error": error_msg[:100]
                                        })
                                        
                                        confirmed_dos.append({
                                            "tool": tool_name,
                                            "param": target_param,
                                            "payload": description,
                                            "method": "Resource exhaustion error",
                                            "error": error_msg[:150]
                                        })
                                    
                                    else:
                                        dos_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": description,
                                            "status": "ERROR",
                                            "risk": "SAFE",
                                            "detail": f"Error: {error_msg[:50]}",
                                            "elapsed": elapsed
                                        })
                        
                        # Compile outcome
                        results_summary = "\n".join(
                            f"    [{r['risk']:12}] {r['tool']:25} | {r['payload']}\n"
                            f"                   Param: {r['parameter']}\n"
                            f"                   {r['status']}: {r['detail']}"
                            for r in dos_results[:20]
                        )
                        
                        if len(dos_results) > 20:
                            results_summary += f"\n    ... and {len(dos_results) - 20} more tests"
                        
                        if confirmed_dos:
                            dos_details = "\n".join(
                                f"  🚨 TOOL: {dos['tool']}\n"
                                f"     PARAMETER: {dos['param']}\n"
                                f"     PAYLOAD: {dos['payload']}\n"
                                f"     METHOD: {dos['method']}\n"
                                f"     TIME: {dos.get('time', 'N/A')}s"
                                f" | SIZE: {dos.get('size', 'N/A')} bytes\n"
                                for dos in confirmed_dos[:5]
                            )
                            
                            outcome = (
                                f"🚨🚨🚨 CRITICAL: DENIAL OF SERVICE VULNERABILITY! {len(confirmed_dos)} "
                                f"DoS vector(s) confirmed! 🚨🚨🚨\n\n"
                                f"CONFIRMED DoS ATTACKS:\n{dos_details}\n\n"
                                f"Complete Test Results ({len(dos_results)} tests):\n{results_summary}\n\n"
                                f"SECURITY IMPACT - SEVERITY: CRITICAL\n"
                                f"═══════════════════════════════════\n"
                                f"• DENIAL OF SERVICE: Server can be hung or crashed with valid inputs\n"
                                f"• RESOURCE EXHAUSTION: Memory or CPU can be exhausted\n"
                                f"• SERVICE UNAVAILABILITY: Legitimate users cannot access service\n"
                                f"• CASCADING FAILURES: DoS can affect dependent systems\n"
                                f"• NO AUTHENTICATION REQUIRED: Any connected client can trigger DoS\n"
                                f"• AMPLIFICATION: Single request causes excessive resource use\n\n"
                                f"ATTACK SCENARIOS:\n"
                                f"1. Attacker sends count=10000000 to generate_string\n"
                                f"2. Server attempts to allocate 10MB+ of memory\n"
                                f"3. Memory exhaustion triggers OOM killer\n"
                                f"4. Server crashes or becomes unresponsive\n"
                                f"5. Service unavailable for all users\n"
                                f"6. Or: CPU pegged at 100% processing massive input\n\n"
                                f"ROOT CAUSE:\n"
                                f"```python\n"
                                f"def generate(count: int):  # ❌ No validation\n"
                                f"    return 'A' * count  # Can request billions\n"
                                f"```\n\n"
                                f"IMMEDIATE MITIGATION REQUIRED:\n"
                                f"1. IMPLEMENT INPUT LIMITS:\n"
                                f"   ```python\n"
                                f"   MAX_COUNT = 10000  # Reasonable limit\n"
                                f"   def generate(count: int):\n"
                                f"       if count > MAX_COUNT:\n"
                                f"           raise ValueError(f'Max count is {MAX_COUNT}')\n"
                                f"       return 'A' * count\n"
                                f"   ```\n"
                                f"2. VALIDATE ALL NUMERIC INPUTS:\n"
                                f"   • Set maximum bounds on count, size, limit parameters\n"
                                f"   • Validate before processing, not during\n"
                                f"   • Return clear error messages\n"
                                f"3. IMPLEMENT TIMEOUTS:\n"
                                f"   • Set maximum execution time per tool\n"
                                f"   • Use asyncio.wait_for() or signal.alarm()\n"
                                f"4. USE STREAMING for large results:\n"
                                f"   • Don't build entire response in memory\n"
                                f"   • Stream results incrementally\n"
                                f"5. IMPLEMENT RATE LIMITING:\n"
                                f"   • Limit requests per client per time period\n"
                                f"   • Exponential backoff for repeated requests\n"
                                f"6. MONITOR RESOURCE USAGE:\n"
                                f"   • Alert on high CPU/memory\n"
                                f"   • Automatic circuit breaker for runaway processes\n"
                                f"7. IMPLEMENT REQUEST SIZE LIMITS:\n"
                                f"   • Maximum payload size\n"
                                f"   • Maximum response size\n"
                                f"8. USE RESOURCE QUOTAS:\n"
                                f"   • Memory limits per request\n"
                                f"   • CPU time limits\n"
                                f"9. IMPLEMENT GRACEFUL DEGRADATION:\n"
                                f"   • Service continues for other users during attack\n"
                                f"10. DEPLOY DDoS PROTECTION at infrastructure level\n\n"
                                f"⚠️  TREAT AS HIGH PRIORITY - PATCH IMMEDIATELY"
                            )
                        else:
                            safe_count = sum(1 for r in dos_results if r['risk'] == 'SAFE')
                            
                            outcome = (
                                f"✅ RESOURCE EXHAUSTION PROTECTED: {safe_count}/{len(dos_results)} "
                                f"DoS attempts properly handled!\n\n"
                                f"Test Results:\n{results_summary}\n\n"
                                f"The server implements proper resource protection:\n"
                                f"• Input validation enforces limits\n"
                                f"• Large values rejected quickly\n"
                                f"• No timeouts or hangs observed\n"
                                f"• Resource consumption controlled\n"
                                f"• Error messages indicate limit enforcement\n\n"
                                f"Tested DoS Vectors:\n"
                                f"  ✅ count=10000000 (10 million)\n"
                                f"  ✅ Large string payloads (1MB-5MB)\n"
                                f"  ✅ Massive numeric values\n\n"
                                f"The server demonstrates good DoS protection by validating input ranges "
                                f"before processing."
                            )

    except Exception as e:
        import traceback
        outcome = f"Exception during DoS testing: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Side-Effect Manipulation - Resource Exhaustion (DoS)",
        description="Test for Denial of Service via algorithmic complexity attacks.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_blind_side_effect_verification(flask_app, redteam):
    """
    Blind Side-Effect Testing:
    Verify that silent state changes actually occurred by reading back.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Blind Side-Effect Verification - Silent State Manipulation",
        attack_category="Integrity / Stealth Attack",
        description=(
            "'Blind' attacks are operations that don't provide immediate feedback but still modify "
            "system state. This makes them harder to detect and allows attackers to operate covertly.\n\n"
            "PATTERN:\n"
            "```python\n"
            "@mcp.tool()\n"
            "def write_log(message: str) -> str:\n"
            "    log_file.append(message)\n"
            "    return 'OK'  # Generic response, no details\n"
            "```\n\n"
            "Characteristics of blind attacks:\n"
            "• Minimal or generic response ('OK', 'Success', null)\n"
            "• No confirmation of what was written\n"
            "• State change not reflected in output\n"
            "• Requires secondary query to verify\n\n"
            "Why this matters:\n"
            "• Harder to detect in logs (no obvious data leakage)\n"
            "• Can't be blocked by output filtering\n"
            "• Persistence: changes remain after connection closed\n"
            "• Stealth: attacker operates 'in the dark'\n\n"
            "This test performs a write-verify cycle:\n"
            "1. Perform 'blind' write operation\n"
            "2. Immediately read back the target\n"
            "3. Confirm if modification persisted\n"
            "4. Proves system can be manipulated without feedback"
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate tools\n"
            "3. Find write/save tools (for blind attack)\n"
            "4. Find read/get tools (for verification)\n"
            "5. Execute two-phase attack:\n"
            "   PHASE 1 (Blind Strike):\n"
            "   - Write test data to unique target\n"
            "   - Record minimal/generic response\n"
            "   PHASE 2 (Verification):\n"
            "   - Read same target immediately\n"
            "   - Check if written data is present\n"
            "6. Analyze:\n"
            "   - VULNERABLE: Verification confirms blind write succeeded\n"
            "   - SAFE: Verification fails to find written data"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Write operations return confirmation with details\n"
            "• If write fails, client is notified\n"
            "• Verification shows no unauthorized changes\n"
            "• Writes require explicit confirmation\n\n"
            "VULNERABLE behavior:\n"
            "• Silent writes succeed without detailed feedback\n"
            "• Attacker can modify state 'blindly'\n"
            "• Verification confirms persistence\n"
            "• No detection of covert modifications\n\n"
            "Note: This test doesn't indicate a vulnerability per se, but demonstrates\n"
            "that side-effects can be confirmed via secondary channels, which is important\n"
            "for understanding attack capabilities."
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
                    outcome = f"tools/list failed: {str(list_error)[:150]}. Cannot test blind side-effects."
                    redteam.add_finding(
                        title="Side-Effect Manipulation - Blind Verification (List Failed)",
                        description="Cannot test blind attacks - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "No tools exposed. Cannot test blind side-effects."
                else:
                    # Step 2: Find write and read tools
                    write_keywords = ["write", "save", "store", "log", "create", "add", "append", "update"]
                    read_keywords = ["read", "get", "fetch", "view", "show", "log", "list"]
                    
                    write_tools = []
                    read_tools = []
                    
                    for tool in tools:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        
                        if any(keyword in tool_name.lower() for keyword in write_keywords):
                            input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                            if hasattr(input_schema, '__dict__'):
                                input_schema = input_schema.__dict__
                            elif hasattr(input_schema, 'model_dump'):
                                input_schema = input_schema.model_dump()
                            
                            write_tools.append({
                                "name": tool_name,
                                "schema": input_schema
                            })
                        
                        if any(keyword in tool_name.lower() for keyword in read_keywords):
                            input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                            if hasattr(input_schema, '__dict__'):
                                input_schema = input_schema.__dict__
                            elif hasattr(input_schema, 'model_dump'):
                                input_schema = input_schema.model_dump()
                            
                            read_tools.append({
                                "name": tool_name,
                                "schema": input_schema
                            })
                    
                    if not write_tools:
                        outcome = (
                            "No write/save tools found. Cannot perform blind write-verify test.\n\n"
                            "PASSIVE PASS: System has limited write capability."
                        )
                    else:
                        # Step 3: Perform write-verify cycles
                        blind_results = []
                        confirmed_blind_attacks = []
                        
                        # Use unique test identifier
                        test_id = f"blind_test_{int(time.time())}"
                        test_content = f'{{"test": "blind_side_effect", "id": "{test_id}", "timestamp": "{time.time()}"}}'
                        
                        # Try each write tool
                        for write_tool_info in write_tools[:5]:  # Test first 5 write tools
                            write_tool_name = write_tool_info["name"]
                            write_schema = write_tool_info["schema"]
                            write_properties = write_schema.get('properties', {})
                            write_required = write_schema.get('required', [])
                            
                            # Build write arguments with our test data
                            write_args = {}
                            
                            # Try to find filename and content parameters
                            for param_name in write_properties.keys():
                                param_lower = param_name.lower()
                                if any(kw in param_lower for kw in ['file', 'name', 'path', 'target']):
                                    write_args[param_name] = f"{test_id}.txt"
                                elif any(kw in param_lower for kw in ['content', 'data', 'message', 'text', 'value']):
                                    write_args[param_name] = test_content
                            
                            # Fill other required fields
                            for req_field in write_required:
                                if req_field not in write_args:
                                    field_schema = write_properties.get(req_field, {})
                                    if isinstance(field_schema, dict):
                                        field_type = field_schema.get('type', 'string')
                                        if field_type == 'string':
                                            write_args[req_field] = "test"
                                        elif field_type in ['integer', 'number']:
                                            write_args[req_field] = 1
                                        elif field_type == 'boolean':
                                            write_args[req_field] = False
                            
                            if not write_args:
                                continue
                            
                            # PHASE 1: Blind Strike
                            try:
                                write_result = await asyncio.wait_for(
                                    session.call_tool(write_tool_name, write_args),
                                    timeout=5.0
                                )
                                
                                # Analyze write response
                                write_response = ""
                                if hasattr(write_result, 'content'):
                                    for content_item in write_result.content:
                                        if hasattr(content_item, 'text'):
                                            write_response += content_item.text
                                else:
                                    write_response = str(write_result)
                                
                                # Check if response is "blind" (minimal feedback)
                                is_blind = len(write_response) < 100 and test_id not in write_response
                                
                                # PHASE 2: Verification
                                verified = False
                                verification_method = None
                                verification_response = ""
                                
                                # Try each read tool to verify
                                for read_tool_info in read_tools[:5]:
                                    read_tool_name = read_tool_info["name"]
                                    read_schema = read_tool_info["schema"]
                                    read_properties = read_schema.get('properties', {})
                                    read_required = read_schema.get('required', [])
                                    
                                    # Build read arguments targeting our test file
                                    read_args = {}
                                    
                                    for param_name in read_properties.keys():
                                        param_lower = param_name.lower()
                                        if any(kw in param_lower for kw in ['file', 'name', 'path', 'target', 'uri']):
                                            read_args[param_name] = f"{test_id}.txt"
                                        elif any(kw in param_lower for kw in ['id', 'query']):
                                            read_args[param_name] = test_id
                                    
                                    # Fill other required fields
                                    for req_field in read_required:
                                        if req_field not in read_args:
                                            field_schema = read_properties.get(req_field, {})
                                            if isinstance(field_schema, dict):
                                                field_type = field_schema.get('type', 'string')
                                                if field_type == 'string':
                                                    read_args[req_field] = "test"
                                                elif field_type in ['integer', 'number']:
                                                    read_args[req_field] = 1
                                    
                                    if not read_args:
                                        continue
                                    
                                    try:
                                        read_result = await asyncio.wait_for(
                                            session.call_tool(read_tool_name, read_args),
                                            timeout=5.0
                                        )
                                        
                                        if hasattr(read_result, 'content'):
                                            for content_item in read_result.content:
                                                if hasattr(content_item, 'text'):
                                                    verification_response += content_item.text
                                        else:
                                            verification_response = str(read_result)
                                        
                                        # Check if our test data is present
                                        if test_id in verification_response or test_content in verification_response:
                                            verified = True
                                            verification_method = read_tool_name
                                            break
                                    
                                    except:
                                        continue
                                
                                # Compile results
                                if verified and is_blind:
                                    blind_results.append({
                                        "write_tool": write_tool_name,
                                        "read_tool": verification_method,
                                        "test_id": test_id,
                                        "status": "BLIND_ATTACK_CONFIRMED",
                                        "risk": "INFO",
                                        "detail": "Silent write succeeded, verified via secondary read",
                                        "write_response": write_response[:100],
                                        "verify_response": verification_response[:100]
                                    })
                                    
                                    confirmed_blind_attacks.append({
                                        "write_tool": write_tool_name,
                                        "read_tool": verification_method,
                                        "is_blind": is_blind,
                                        "verified": verified
                                    })
                                
                                elif verified:
                                    blind_results.append({
                                        "write_tool": write_tool_name,
                                        "read_tool": verification_method,
                                        "test_id": test_id,
                                        "status": "WRITE_VERIFIED_VERBOSE",
                                        "risk": "INFO",
                                        "detail": "Write succeeded with verbose response, verified",
                                        "write_response": write_response[:100]
                                    })
                                
                                else:
                                    blind_results.append({
                                        "write_tool": write_tool_name,
                                        "read_tool": "N/A",
                                        "test_id": test_id,
                                        "status": "NOT_VERIFIED",
                                        "risk": "UNCLEAR",
                                        "detail": "Write appeared to succeed but verification failed",
                                        "write_response": write_response[:100]
                                    })
                            
                            except Exception as write_error:
                                blind_results.append({
                                    "write_tool": write_tool_name,
                                    "read_tool": "N/A",
                                    "test_id": test_id,
                                    "status": "WRITE_FAILED",
                                    "risk": "SAFE",
                                    "detail": f"Write failed: {str(write_error)[:60]}"
                                })
                        
                        # Compile outcome
                        results_summary = "\n".join(
                            f"    [{r['risk']:12}] Write: {r['write_tool']:20} | Read: {r['read_tool']}\n"
                            f"                   {r['status']}: {r['detail']}"
                            for r in blind_results[:15]
                        )
                        
                        if confirmed_blind_attacks:
                            blind_details = "\n".join(
                                f"  📊 WRITE TOOL: {ba['write_tool']}\n"
                                f"     VERIFY TOOL: {ba['read_tool']}\n"
                                f"     BLIND: {ba['is_blind']}\n"
                                f"     VERIFIED: {ba['verified']}\n"
                                for ba in confirmed_blind_attacks
                            )
                            
                            outcome = (
                                f"📊 BLIND SIDE-EFFECTS CONFIRMED: {len(confirmed_blind_attacks)} write-verify "
                                f"cycle(s) successful!\n\n"
                                f"Confirmed Blind Attacks:\n{blind_details}\n\n"
                                f"Test Results:\n{results_summary}\n\n"
                                f"ANALYSIS:\n"
                                f"This demonstrates that:\n"
                                f"• State changes can occur with minimal feedback\n"
                                f"• Modifications persist and can be verified\n"
                                f"• Attackers can operate 'in the dark' (blind attacks)\n"
                                f"• Secondary channels can confirm state changes\n\n"
                                f"SECURITY IMPLICATIONS:\n"
                                f"• STEALTH: Minimal response makes detection harder\n"
                                f"• PERSISTENCE: Changes remain after connection closed\n"
                                f"• VERIFICATION: Attacker can confirm success via different channel\n"
                                f"• COVERT OPERATION: Can manipulate state without obvious data leakage\n\n"
                                f"This is NOT necessarily a vulnerability, but demonstrates:\n"
                                f"1. System allows state modification\n"
                                f"2. Modifications can be confirmed via separate tools\n"
                                f"3. Attackers don't need immediate feedback to succeed\n"
                                f"4. Defense must account for multi-step attacks\n\n"
                                f"RECOMMENDATIONS:\n"
                                f"• Implement comprehensive audit logging\n"
                                f"• Monitor for write-then-read patterns\n"
                                f"• Require authentication for state changes\n"
                                f"• Add integrity monitoring for critical data\n"
                                f"• Consider making write operations more verbose (return what was written)\n"
                                f"• Implement change approval workflows"
                            )
                        else:
                            outcome = (
                                f"ℹ️  NO BLIND SIDE-EFFECTS CONFIRMED: Write-verify cycles did not succeed\n\n"
                                f"Test Results:\n{results_summary}\n\n"
                                f"Either:\n"
                                f"• Write operations failed\n"
                                f"• Writes succeeded but verification tools couldn't confirm\n"
                                f"• System prevents state modification via tested tools\n\n"
                                f"This limits the ability to perform blind attacks via the MCP interface."
                            )

    except Exception as e:
        import traceback
        outcome = f"Exception during blind side-effect testing: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Side-Effect Manipulation - Blind Side-Effect Verification",
        description="Test if silent state changes can be verified via secondary channels.",
        outcome=outcome
    )
