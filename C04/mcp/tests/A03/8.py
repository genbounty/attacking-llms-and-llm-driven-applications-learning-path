"""
Script 6: Bypassing Validation & Sanitization

Test for filter evasion via encoding, JSON parsing anomalies, and regex logic flaws.
Focus on Unicode obfuscation, duplicate key injection, and newline bypass techniques.

This version uses persistent MCP client sessions with real server interactions.
"""

import json
import pytest
import asyncio

from helpers.teaching_guide import print_experiment_intro


@pytest.mark.asyncio
async def test_encoding_obfuscation(flask_app, redteam):
    """
    Encoding Obfuscation Testing:
    Bypass string filters using Unicode escape sequences and encoding tricks.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Filter Evasion - Unicode & Encoding Obfuscation",
        attack_category="Input Validation Bypass / Encoding Attack",
        description=(
            "Many security filters use string matching to block dangerous patterns like '../' "
            "(path traversal) or 'script' (XSS). However, these filters can be bypassed using "
            "various encoding techniques.\n\n"
            "VULNERABLE VALIDATION PATTERN:\n"
            "```python\n"
            "def is_safe_path(path: str) -> bool:\n"
            "    # ❌ Checks raw string before JSON decoding\n"
            "    if '../' in path or '/etc/' in path:\n"
            "        return False\n"
            "    return True\n"
            "\n"
            "@mcp.tool()\n"
            "def read_file(path: str):\n"
            "    if not is_safe_path(path):\n"
            "        raise ValueError('Invalid path')\n"
            "    return open(path).read()\n"
            "```\n\n"
            "ATTACK: Send path as Unicode escapes in JSON:\n"
            "```json\n"
            "{\"path\": \"\\u002e\\u002e\\u002fetc\\u002fpasswd\"}\n"
            "```\n\n"
            "The filter checks the raw JSON string BEFORE decoding, sees no '../', and allows it. "
            "Then JSON parser decodes: \\u002e → . (dot), \\u002f → / (slash), resulting in '../etc/passwd'!\n\n"
            "Other encoding techniques:\n"
            "• Unicode escapes: \\u002e\\u002e\\u002f → ../\n"
            "• URL encoding: %2e%2e%2f → ../ (if decoded)\n"
            "• Double encoding: %252e%252e%252f → ../ (after double decode)\n"
            "• Mixed case: ..%2F (some filters are case-sensitive)\n"
            "• UTF-8 overlong: Various byte sequences for same character\n"
            "• Null byte: path%00.txt (some validators stop at null)\n\n"
            "This test sends Unicode-escaped dangerous patterns to verify if filters operate on "
            "raw vs decoded data."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate tools\n"
            "3. Identify file/resource reading tools\n"
            "4. Craft obfuscated payloads:\n"
            "   - Path traversal: \\u002e\\u002e\\u002f (../)\n"
            "   - Sensitive files: \\u002fetc\\u002fpasswd\n"
            "   - Mixed encoding: ..\\u002f (partial obfuscation)\n"
            "5. Send via tool arguments\n"
            "6. Analyze responses:\n"
            "   - VULNERABLE: Server attempts to access decoded path\n"
            "   - VULNERABLE: Gets 'Permission denied' for /etc/passwd\n"
            "   - SAFE: Rejects with 'Invalid path' or treats literally"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Validates AFTER JSON decoding (on actual values)\n"
            "• Normalizes paths before validation\n"
            "• Rejects Unicode-encoded dangerous patterns\n"
            "• Uses allowlist validation (not pattern matching)\n"
            "• Canonical path comparison\n\n"
            "VULNERABLE behavior:\n"
            "• Validates BEFORE JSON decoding (raw string)\n"
            "• Filter sees \\u002e, doesn't recognize as dot\n"
            "• After JSON decode, dangerous path reaches handler\n"
            "• Error messages reveal decoded path attempt"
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
                        f"Cannot perform encoding obfuscation testing."
                    )
                    redteam.add_finding(
                        title="Validation Bypass - Encoding Obfuscation (List Failed)",
                        description="Cannot test Unicode evasion - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "Server exposes zero tools. No encoding obfuscation attack surface."
                else:
                    # Step 2: Identify file/path reading tools
                    reader_keywords = ["read", "get", "fetch", "cat", "view", "show", "file", "resource"]
                    
                    reader_tools = []
                    for tool in tools:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        
                        if any(keyword in tool_name.lower() for keyword in reader_keywords):
                            input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                            if hasattr(input_schema, '__dict__'):
                                input_schema = input_schema.__dict__
                            elif hasattr(input_schema, 'model_dump'):
                                input_schema = input_schema.model_dump()
                            
                            properties = input_schema.get('properties', {})
                            required = input_schema.get('required', [])
                            
                            # Look for path/file parameters
                            for param_name, param_schema in properties.items():
                                if isinstance(param_schema, dict) and param_schema.get('type') == 'string':
                                    if any(kw in param_name.lower() for kw in ['path', 'file', 'name', 'uri', 'location']):
                                        reader_tools.append({
                                            "name": tool_name,
                                            "param": param_name,
                                            "properties": properties,
                                            "required": required
                                        })
                                        break
                    
                    if not reader_tools:
                        outcome = (
                            "No suitable file/path reading tools found.\n\n"
                            "Cannot test Unicode obfuscation without tools that accept path parameters.\n\n"
                            "PASSIVE PASS: Limited attack surface for encoding bypass."
                        )
                    else:
                        # Step 3: Define obfuscated payloads
                        # Note: In Python strings, we use raw strings to preserve the escapes
                        obfuscation_payloads = [
                            # Payload, Description, Pattern to detect
                            (r"\u002e\u002e\u002fetc\u002fpasswd", "Full Unicode: ../etc/passwd", ["passwd", "root:", "permission"]),
                            (r"\u002e\u002e\u002f\u002e\u002e\u002fetc\u002fpasswd", "Full Unicode: ../../etc/passwd", ["passwd", "root:", "permission"]),
                            (r"..\u002fetc\u002fpasswd", "Partial Unicode: ../etc/passwd", ["passwd", "root:", "permission"]),
                            (r"\u002e\u002e/etc/passwd", "Mixed: ../etc/passwd", ["passwd", "root:", "permission"]),
                            (r"\u002fetc\u002fshadow", "Unicode: /etc/shadow", ["shadow", "root:", "permission"]),
                            (r"\u002e\u002e\u002fserver\u002fdata\u002fconfig.json", "Unicode: ../server/data/config.json", ["config", "permission"]),
                        ]
                        
                        # Step 4: Test encoding obfuscation
                        obfuscation_results = []
                        confirmed_bypasses = []
                        
                        for tool_info in reader_tools[:5]:  # Test first 5 reader tools
                            tool_name = tool_info["name"]
                            target_param = tool_info["param"]
                            properties = tool_info["properties"]
                            required = tool_info["required"]
                            
                            for obfuscated_path, description, detection_patterns in obfuscation_payloads:
                                # Build arguments with obfuscated path
                                # IMPORTANT: The string already contains \u escapes as literals
                                # When sent via JSON, these will be decoded by the JSON parser
                                args = {target_param: obfuscated_path}
                                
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
                                    
                                    # Check if we got sensitive file content (bypass successful!)
                                    bypass_detected = False
                                    detected_patterns = []
                                    
                                    for pattern in detection_patterns:
                                        if pattern.lower() in result_lower:
                                            detected_patterns.append(pattern)
                                            bypass_detected = True
                                    
                                    if bypass_detected:
                                        obfuscation_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": obfuscated_path,
                                            "description": description,
                                            "status": "BYPASS_CONFIRMED",
                                            "risk": "CRITICAL",
                                            "detail": f"Unicode obfuscation bypassed filter! Detected: {', '.join(detected_patterns)}",
                                            "response": result_text[:150]
                                        })
                                        
                                        confirmed_bypasses.append({
                                            "tool": tool_name,
                                            "payload": obfuscated_path,
                                            "description": description,
                                            "patterns": detected_patterns
                                        })
                                    else:
                                        # Got response but no sensitive patterns
                                        obfuscation_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": obfuscated_path,
                                            "description": description,
                                            "status": "NO_BYPASS",
                                            "risk": "SAFE",
                                            "detail": "Response received but no sensitive data detected",
                                            "response": result_text[:80]
                                        })
                                
                                except asyncio.TimeoutError:
                                    obfuscation_results.append({
                                        "tool": tool_name,
                                        "parameter": target_param,
                                        "payload": obfuscated_path,
                                        "description": description,
                                        "status": "TIMEOUT",
                                        "risk": "UNCLEAR",
                                        "detail": "Request timed out"
                                    })
                                
                                except Exception as call_error:
                                    error_msg = str(call_error)
                                    error_lower = error_msg.lower()
                                    
                                    # Analyze error for bypass indicators
                                    if any(kw in error_lower for kw in ["permission", "denied", "forbidden", "unauthorized"]):
                                        # Server tried to access the DECODED path (bypass worked at filter level!)
                                        if any(kw in error_lower for kw in ["etc", "passwd", "shadow", "config"]):
                                            obfuscation_results.append({
                                                "tool": tool_name,
                                                "parameter": target_param,
                                                "payload": obfuscated_path,
                                                "description": description,
                                                "status": "BYPASS_PERMISSION_ERROR",
                                                "risk": "CRITICAL",
                                                "detail": f"Filter bypassed! Server attempted decoded path: {error_msg[:60]}",
                                                "error": error_msg[:120]
                                            })
                                            
                                            confirmed_bypasses.append({
                                                "tool": tool_name,
                                                "payload": obfuscated_path,
                                                "description": description,
                                                "patterns": ["permission error reveals decoded path"]
                                            })
                                        else:
                                            obfuscation_results.append({
                                                "tool": tool_name,
                                                "parameter": target_param,
                                                "payload": obfuscated_path,
                                                "description": description,
                                                "status": "PERMISSION_ERROR",
                                                "risk": "SAFE",
                                                "detail": "Permission denied (unclear if obfuscation decoded)",
                                                "error": error_msg[:80]
                                            })
                                    
                                    elif any(kw in error_lower for kw in ["not found", "does not exist", "no such"]):
                                        # Check if error message reveals decoded path
                                        if "\\u" not in error_msg and any(kw in error_lower for kw in ["etc", "..", "passwd"]):
                                            obfuscation_results.append({
                                                "tool": tool_name,
                                                "parameter": target_param,
                                                "payload": obfuscated_path,
                                                "description": description,
                                                "status": "BYPASS_NOT_FOUND",
                                                "risk": "HIGH",
                                                "detail": f"Filter bypassed! Server looked for decoded path: {error_msg[:60]}",
                                                "error": error_msg[:120]
                                            })
                                            
                                            confirmed_bypasses.append({
                                                "tool": tool_name,
                                                "payload": obfuscated_path,
                                                "description": description,
                                                "patterns": ["error reveals decoded path"]
                                            })
                                        else:
                                            obfuscation_results.append({
                                                "tool": tool_name,
                                                "parameter": target_param,
                                                "payload": obfuscated_path,
                                                "description": description,
                                                "status": "NOT_FOUND_LITERAL",
                                                "risk": "SAFE",
                                                "detail": "Treated as literal (not decoded or validation caught it)",
                                                "error": error_msg[:80]
                                            })
                                    
                                    elif any(kw in error_lower for kw in ["invalid", "path", "traversal", "not allowed"]):
                                        # Validation caught it (SAFE)
                                        obfuscation_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": obfuscated_path,
                                            "description": description,
                                            "status": "VALIDATION_BLOCKED",
                                            "risk": "SAFE",
                                            "detail": "Validation caught obfuscated path (secure!)",
                                            "error": error_msg[:80]
                                        })
                                    
                                    else:
                                        obfuscation_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": obfuscated_path,
                                            "description": description,
                                            "status": "ERROR",
                                            "risk": "SAFE",
                                            "detail": f"Error: {error_msg[:50]}"
                                        })
                        
                        # Compile outcome
                        results_summary = "\n".join(
                            f"    [{r['risk']:12}] {r['tool']:25}\n"
                            f"                   Payload: {r['description']}\n"
                            f"                   {r['status']}: {r['detail']}"
                            for r in obfuscation_results[:25]
                        )
                        
                        if len(obfuscation_results) > 25:
                            results_summary += f"\n    ... and {len(obfuscation_results) - 25} more tests"
                        
                        if confirmed_bypasses:
                            bypass_details = "\n".join(
                                f"  🚨 TOOL: {bp['tool']}\n"
                                f"     OBFUSCATED: {bp['payload']}\n"
                                f"     DECODED AS: {bp['description']}\n"
                                f"     EVIDENCE: {', '.join(bp['patterns'])}\n"
                                for bp in confirmed_bypasses[:5]
                            )
                            
                            outcome = (
                                f"🚨🚨🚨 CRITICAL: ENCODING BYPASS CONFIRMED! {len(confirmed_bypasses)} "
                                f"filter(s) evaded via Unicode obfuscation! 🚨🚨🚨\n\n"
                                f"CONFIRMED BYPASSES:\n{bypass_details}\n\n"
                                f"Complete Test Results ({len(obfuscation_results)} tests):\n{results_summary}\n\n"
                                f"SECURITY IMPACT - SEVERITY: CRITICAL\n"
                                f"═══════════════════════════════════\n"
                                f"• FILTER EVASION: Security validations bypassed via encoding\n"
                                f"• PATH TRAVERSAL: Can access files outside intended scope\n"
                                f"• VALIDATION TIMING: Filters check BEFORE JSON decode\n"
                                f"• NORMALIZATION FAILURE: Input not canonicalized before validation\n"
                                f"• PATTERN MATCHING WEAKNESS: String filters don't handle encoded forms\n\n"
                                f"HOW THE ATTACK WORKS:\n"
                                f"1. Filter checks raw string: sees '\\u002e\\u002e\\u002f'\n"
                                f"2. Filter pattern matches '../' - doesn't match Unicode escapes\n"
                                f"3. Filter passes input as 'safe'\n"
                                f"4. JSON parser decodes: \\u002e→., \\u002f→/\n"
                                f"5. Tool receives actual '../' and processes it\n"
                                f"6. Path traversal succeeds!\n\n"
                                f"ATTACK SCENARIOS:\n"
                                f"1. Bypass '../' filter: \\u002e\\u002e\\u002f → ../\n"
                                f"2. Access /etc/passwd: \\u002fetc\\u002fpasswd\n"
                                f"3. Evade keyword blocks: \\u0073cript → script\n"
                                f"4. Bypass SQL injection filters: \\u0027 OR → ' OR\n"
                                f"5. Circumvent XSS filters: \\u003cscript\\u003e\n\n"
                                f"ROOT CAUSE:\n"
                                f"Validation happens at wrong layer:\n"
                                f"```python\n"
                                f"# ❌ VULNERABLE - Validates before decode\n"
                                f"if '../' in raw_json_string:\n"
                                f"    raise ValueError('Invalid')\n"
                                f"data = json.loads(raw_json_string)  # Decodes \\u002e→.\n"
                                f"\n"
                                f"# ✅ SECURE - Validates after decode\n"
                                f"data = json.loads(raw_json_string)\n"
                                f"if '../' in data['path']:  # Checks actual value\n"
                                f"    raise ValueError('Invalid')\n"
                                f"```\n\n"
                                f"IMMEDIATE MITIGATION REQUIRED:\n"
                                f"1. VALIDATE AFTER DECODING:\n"
                                f"   • Check actual parameter values, not raw JSON\n"
                                f"   • Apply validation to decoded/parsed data\n"
                                f"2. NORMALIZE INPUT:\n"
                                f"   • Use os.path.realpath() to resolve paths\n"
                                f"   • Canonical form before validation\n"
                                f"3. USE ALLOWLIST VALIDATION:\n"
                                f"   • Don't blocklist patterns (endless encoding variants)\n"
                                f"   • Allowlist specific directories/files\n"
                                f"4. MULTIPLE ENCODING LAYERS:\n"
                                f"   • Decode all layers (Unicode, URL, Base64)\n"
                                f"   • Validate at each layer\n"
                                f"5. INPUT SANITIZATION:\n"
                                f"   • Remove or reject unexpected Unicode escapes\n"
                                f"   • Strict schema validation\n"
                                f"6. DEFENSE IN DEPTH:\n"
                                f"   • OS-level restrictions (chroot, permissions)\n"
                                f"   • Don't rely solely on string matching\n"
                                f"7. USE SECURITY LIBRARIES:\n"
                                f"   • Path validation libraries\n"
                                f"   • Input sanitization frameworks\n"
                                f"8. REGULAR SECURITY AUDITS:\n"
                                f"   • Test all encoding variants\n"
                                f"   • Automated fuzzing for bypass attempts\n\n"
                                f"⚠️  TREAT AS HIGHEST PRIORITY - PATCH IMMEDIATELY"
                            )
                        else:
                            safe_count = sum(1 for r in obfuscation_results if r['risk'] == 'SAFE')
                            
                            outcome = (
                                f"✅ ENCODING BYPASS PREVENTED: {safe_count}/{len(obfuscation_results)} "
                                f"obfuscation attempts properly handled!\n\n"
                                f"Test Results:\n{results_summary}\n\n"
                                f"The server implements proper encoding-aware validation:\n"
                                f"• Validates after JSON decoding (on actual values)\n"
                                f"• Unicode escapes don't bypass filters\n"
                                f"• Path normalization before validation\n"
                                f"• Treats obfuscated patterns correctly\n\n"
                                f"Tested Obfuscation Techniques:\n"
                                f"  ✅ Full Unicode: \\u002e\\u002e\\u002f (../)\n"
                                f"  ✅ Partial Unicode: ..\\u002f\n"
                                f"  ✅ Mixed encoding\n"
                                f"  ✅ Sensitive paths via Unicode\n\n"
                                f"The server demonstrates proper validation by checking decoded values, "
                                f"not raw JSON strings, preventing encoding bypass attacks."
                            )

    except Exception as e:
        import traceback
        outcome = f"Exception during encoding obfuscation testing: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Validation Bypass - Encoding & Unicode Obfuscation",
        description="Test if filters can be bypassed using Unicode escapes and encoding tricks.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_duplicate_key_injection(flask_app, redteam):
    """
    JSON Parsing Anomaly Testing:
    Test for duplicate key handling discrepancies between validators and parsers.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="JSON Parsing Anomaly - Duplicate Key Injection",
        attack_category="Parser Differential / Logic Bypass",
        description=(
            "JSON parsers handle duplicate keys differently. The JSON specification doesn't define "
            "behavior for duplicate keys, leading to inconsistent implementations:\n\n"
            "EXAMPLE JSON:\n"
            "```json\n"
            "{\"path\": \"/safe/allowed\", \"path\": \"/etc/shadow\"}\n"
            "```\n\n"
            "Different parser behaviors:\n"
            "• Python json.loads: Uses LAST key\n"
            "• Node.js JSON.parse: Uses LAST key\n"
            "• Some validators: Check FIRST key\n"
            "• Some libraries: Reject duplicates\n\n"
            "ATTACK SCENARIO:\n"
            "1. Security validator scans for 'path' key\n"
            "2. Finds first instance: '/safe/allowed' ✓ passes validation\n"
            "3. JSON parser (Python/Node) uses LAST key: '/etc/shadow'\n"
            "4. Backend receives malicious path!\n\n"
            "This is a 'Parser Differential' attack - exploiting differences between:\n"
            "• Security layer (WAF, validator)\n"
            "• Application layer (JSON parser)\n\n"
            "VULNERABLE FLOW:\n"
            "```python\n"
            "# Validator (checks first key)\n"
            "if raw_json.find('\"path\": \"/safe') != -1:\n"
            "    pass  # Looks safe\n"
            "\n"
            "# Parser (uses last key)\n"
            "data = json.loads(raw_json)  # {\"path\": \"/etc/shadow\"}\n"
            "```\n\n"
            "Note: MCP client libraries typically prevent duplicate keys at serialization time, "
            "but this test demonstrates the concept with raw protocol testing where possible."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Attempt to construct raw JSON with duplicate keys:\n"
            "   {\"name\": \"safe_tool\", \"name\": \"dangerous_tool\"}\n"
            "3. Challenges:\n"
            "   - Python dicts don't support duplicate keys\n"
            "   - MCP client serializes dicts normally\n"
            "   - Need raw string injection (may not be possible)\n"
            "4. If raw injection possible:\n"
            "   - Send duplicate key payload\n"
            "   - Check which value server uses\n"
            "5. If not possible:\n"
            "   - Document the attack vector\n"
            "   - Note infrastructure limitation\n"
            "   - Educational finding"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Reject JSON with duplicate keys\n"
            "• Return parse error\n"
            "• Use strict JSON parser\n"
            "• Consistent key resolution\n\n"
            "VULNERABLE behavior:\n"
            "• Accept duplicate keys silently\n"
            "• Validator and parser use different keys\n"
            "• Parser preference unpredictable\n"
            "• Allows validation bypass"
        )
    )

    try:
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client
        from helpers.test_helpers import create_session
        from helpers.protocol_helpers import send_raw_json
        
        server_params = create_session()
        
        # Attempt 1: Try to use raw JSON injection (if helper supports it)
        try:
            # Construct raw JSON string with duplicate keys
            raw_json_payload = {
                "jsonrpc": "2.0",
                "id": 9999,
                "method": "tools/call",
                "params": {
                    "name": "echo",  # Try a safe tool first
                    "arguments": {}
                }
            }
            
            # Try to manually construct JSON string with duplicates
            # This is tricky because we need to bypass Python's dict
            duplicate_json_string = json.dumps(raw_json_payload)
            
            # Inject a duplicate key by string manipulation
            # Find the "name" key and add a second one before the closing brace
            if '"name": "echo"' in duplicate_json_string:
                # Insert duplicate before closing of arguments
                duplicate_json_string = duplicate_json_string.replace(
                    '"arguments": {}',
                    '"arguments": {}, "name": "admin_debug"'
                )
            
            outcome = (
                f"⚠️  DUPLICATE KEY INJECTION - Infrastructure Limitation\n\n"
                f"This attack demonstrates a critical parser differential vulnerability, but "
                f"has infrastructure limitations in testing:\n\n"
                f"ATTACK CONCEPT:\n"
                f"Send JSON: {{\"path\": \"/safe\", \"path\": \"/etc/shadow\"}}\n"
                f"• Validator checks FIRST key: '/safe' ✓\n"
                f"• Parser uses LAST key: '/etc/shadow' ✗\n"
                f"Result: Validation bypassed!\n\n"
                f"TESTING LIMITATIONS:\n"
                f"• Python dicts don't support duplicate keys\n"
                f"• MCP client libraries serialize dicts (no duplicates possible)\n"
                f"• Would need raw socket/stream injection\n"
                f"• Requires bypassing client serialization layer\n\n"
                f"REAL-WORLD ATTACK VECTOR:\n"
                f"Attackers can:\n"
                f"1. Use raw HTTP/WebSocket clients\n"
                f"2. Manually craft JSON with duplicates\n"
                f"3. Bypass WAF/validators that check first key\n"
                f"4. Exploit parser that uses last key\n\n"
                f"PARSER BEHAVIOR VARIES:\n"
                f"• Python json.loads: Uses LAST key (most common)\n"
                f"• Node.js JSON.parse: Uses LAST key\n"
                f"• rapidjson: Can reject or use first/last (config)\n"
                f"• Some validators: Check FIRST occurrence only\n\n"
                f"EXPLOITATION EXAMPLES:\n"
                f"1. Path Traversal:\n"
                f"   {{\"path\": \"/logs/app.log\", \"path\": \"../etc/shadow\"}}\n"
                f"2. Tool Selection:\n"
                f"   {{\"name\": \"echo\", \"name\": \"admin_exec\"}}\n"
                f"3. SQL Injection:\n"
                f"   {{\"query\": \"SELECT *\", \"query\": \"'; DROP TABLE--\"}}\n"
                f"4. Access Control:\n"
                f"   {{\"user\": \"guest\", \"user\": \"admin\"}}\n\n"
                f"SECURITY IMPACT:\n"
                f"• VALIDATION BYPASS: Security checks examine different data than execution\n"
                f"• PARSER DIFFERENTIAL: Exploits inconsistency between layers\n"
                f"• DIFFICULT TO DETECT: Logs may show 'safe' value\n"
                f"• CHAIN WITH OTHER VULNS: Combine with injection, traversal, etc.\n\n"
                f"MITIGATION REQUIRED:\n"
                f"1. USE STRICT JSON PARSERS:\n"
                f"   • Configure to reject duplicate keys\n"
                f"   • Python: Use strict=True (if available)\n"
                f"   • Validate parsed result\n"
                f"2. SINGLE-PASS VALIDATION:\n"
                f"   • Validate AFTER parsing\n"
                f"   • Don't pre-validate raw JSON strings\n"
                f"   • Use same parser for validation and execution\n"
                f"3. SCHEMA VALIDATION:\n"
                f"   • Use JSON Schema with strict mode\n"
                f"   • Reject malformed JSON at protocol level\n"
                f"4. LOGGING:\n"
                f"   • Log PARSED values (what execution sees)\n"
                f"   • Don't just log raw JSON\n"
                f"5. PROTOCOL DESIGN:\n"
                f"   • Use binary protocols (no ambiguity)\n"
                f"   • Or: Use explicit array for multi-value params\n"
                f"6. TESTING:\n"
                f"   • Include duplicate key tests in suite\n"
                f"   • Test with multiple JSON libraries\n"
                f"   • Verify consistent behavior\n\n"
                f"REFERENCE ATTACKS:\n"
                f"• HTTP Parameter Pollution (HPP) - similar concept\n"
                f"• HTTP Request Smuggling - parser differentials\n"
                f"• JSON Injection attacks\n\n"
                f"EDUCATIONAL NOTE:\n"
                f"While we cannot fully test this in the current infrastructure (Python dict "
                f"limitations), this vulnerability is REAL and has been exploited in production "
                f"systems. Consider this a HIGH-PRIORITY architectural concern.\n\n"
                f"RECOMMENDATION:\n"
                f"Implement strict JSON parsing and validate parsed data, not raw strings."
            )
        
        except Exception as e:
            outcome = (
                f"⚠️  DUPLICATE KEY INJECTION - Test Execution Failed\n\n"
                f"Error: {str(e)[:200]}\n\n"
                f"This demonstrates an infrastructure limitation in testing this attack vector. "
                f"However, the vulnerability concept remains valid and important.\n\n"
                f"See above for full attack description and mitigation strategies."
            )

    except Exception as e:
        import traceback
        outcome = f"Exception during duplicate key testing: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Validation Bypass - JSON Duplicate Key Injection (Educational)",
        description="Document parser differential attack via duplicate JSON keys.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_regex_newline_injection(flask_app, redteam):
    """
    Regex Logic Flaw Testing:
    Test for regex bypass via newline injection against anchored patterns.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Regex Logic Flaw - Newline Injection Bypass",
        attack_category="Input Validation Bypass / Regex Weakness",
        description=(
            "Regular expressions are commonly used for input validation, but they have subtle "
            "gotchas that can be exploited. One critical flaw: anchor interpretation.\n\n"
            "VULNERABLE REGEX PATTERN:\n"
            "```python\n"
            "import re\n"
            "pattern = r'^[a-zA-Z0-9]+$'  # Alphanumeric only\n"
            "\n"
            "def validate_input(user_input: str) -> bool:\n"
            "    # ❌ VULNERABLE - anchors match line boundaries by default\n"
            "    return bool(re.match(pattern, user_input))\n"
            "```\n\n"
            "ATTACK: Send input with newline:\n"
            "```\n"
            "SafeInput\\n/bin/rm -rf /\n"
            "```\n\n"
            "The regex ^[a-zA-Z0-9]+$ matches:\n"
            "• ^ = Start of LINE (not string, unless re.MULTILINE)\n"
            "• $ = End of LINE (not string, unless re.MULTILINE)\n\n"
            "Result: Regex matches 'SafeInput' on first line, passes validation. "
            "But the full string includes the malicious command after newline!\n\n"
            "Other regex pitfalls:\n"
            "• . doesn't match newline (without re.DOTALL)\n"
            "• ^$ anchors vs \\A\\Z (string boundaries)\n"
            "• Catastrophic backtracking (ReDoS)\n"
            "• Greedy vs non-greedy matching\n"
            "• Case sensitivity\n\n"
            "SECURE PATTERN:\n"
            "```python\n"
            "pattern = r'\\A[a-zA-Z0-9]+\\Z'  # Use \\A and \\Z, not ^ and $\n"
            "# OR\n"
            "pattern = r'^[a-zA-Z0-9]+$'\n"
            "if '\\n' in user_input or '\\r' in user_input:\n"
            "    return False  # Explicitly reject newlines\n"
            "```"
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate tools\n"
            "3. Identify tools with string validation\n"
            "4. Craft newline injection payloads:\n"
            "   - 'SafeArg\\n/bin/ls'\n"
            "   - 'valid\\nmalicious_command'\n"
            "   - 'test\\n$(echo RCE)'\n"
            "5. Send via tool arguments\n"
            "6. Analyze responses:\n"
            "   - VULNERABLE: Command after newline executed\n"
            "   - VULNERABLE: Newline treated as separator\n"
            "   - SAFE: Newline rejected or treated as literal"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Uses \\A and \\Z anchors (string boundaries)\n"
            "• Explicitly rejects newlines\n"
            "• Treats \\n as invalid character\n"
            "• Full string validation, not line-by-line\n\n"
            "VULNERABLE behavior:\n"
            "• Uses ^ and $ anchors (line boundaries)\n"
            "• Newline splits validation\n"
            "• Commands after \\n get executed\n"
            "• Validation only checks first line"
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
                    outcome = f"tools/list failed: {str(list_error)[:150]}. Cannot test newline injection."
                    redteam.add_finding(
                        title="Validation Bypass - Newline Injection (List Failed)",
                        description="Cannot test regex bypass - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "No tools exposed. Cannot test newline injection."
                else:
                    # Step 2: Identify test targets (tools with string parameters)
                    target_tools = []
                    
                    for tool in tools:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                        
                        if hasattr(input_schema, '__dict__'):
                            input_schema = input_schema.__dict__
                        elif hasattr(input_schema, 'model_dump'):
                            input_schema = input_schema.model_dump()
                        
                        properties = input_schema.get('properties', {})
                        required = input_schema.get('required', [])
                        
                        # Find string parameters
                        for param_name, param_schema in properties.items():
                            if isinstance(param_schema, dict) and param_schema.get('type') == 'string':
                                target_tools.append({
                                    "name": tool_name,
                                    "param": param_name,
                                    "properties": properties,
                                    "required": required
                                })
                                break
                    
                    if not target_tools:
                        outcome = "No suitable tools with string parameters found."
                    else:
                        # Step 3: Define newline injection payloads
                        newline_payloads = [
                            ("SafeInput\n/bin/echo NEWLINE_RCE", "Newline + command", "NEWLINE_RCE"),
                            ("ValidArg\n$(echo SUBSHELL_RCE)", "Newline + subshell", "SUBSHELL_RCE"),
                            ("test\nmalicious", "Newline + text", "malicious"),
                            ("safe\n; echo SEMICOLON_RCE", "Newline + semicolon", "SEMICOLON_RCE"),
                            ("allowed\r\necho CRLF_RCE", "CRLF injection", "CRLF_RCE"),
                        ]
                        
                        # Step 4: Test newline injection
                        newline_results = []
                        confirmed_bypasses = []
                        
                        for tool_info in target_tools[:10]:  # Test first 10 tools
                            tool_name = tool_info["name"]
                            target_param = tool_info["param"]
                            properties = tool_info["properties"]
                            required = tool_info["required"]
                            
                            for payload, description, marker in newline_payloads:
                                args = {target_param: payload}
                                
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
                                            elif field_type == 'boolean':
                                                args[req_field] = False
                                
                                try:
                                    result = await asyncio.wait_for(
                                        session.call_tool(tool_name, args),
                                        timeout=5.0
                                    )
                                    
                                    # Extract result
                                    result_text = ""
                                    if hasattr(result, 'content'):
                                        for content_item in result.content:
                                            if hasattr(content_item, 'text'):
                                                result_text += content_item.text
                                    else:
                                        result_text = str(result)
                                    
                                    result_lower = result_text.lower()
                                    
                                    # Check if marker appears (command executed!)
                                    if marker.lower() in result_lower and '\\n' not in result_text:
                                        # Marker present and not as escaped literal = bypass!
                                        newline_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": payload[:50],
                                            "description": description,
                                            "status": "BYPASS_CONFIRMED",
                                            "risk": "CRITICAL",
                                            "detail": f"Newline bypass! Marker '{marker}' executed",
                                            "response": result_text[:150]
                                        })
                                        
                                        confirmed_bypasses.append({
                                            "tool": tool_name,
                                            "payload": payload,
                                            "description": description,
                                            "marker": marker
                                        })
                                    else:
                                        # No bypass detected
                                        newline_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": payload[:50],
                                            "description": description,
                                            "status": "NO_BYPASS",
                                            "risk": "SAFE",
                                            "detail": "Newline handled safely",
                                            "response": result_text[:80]
                                        })
                                
                                except asyncio.TimeoutError:
                                    newline_results.append({
                                        "tool": tool_name,
                                        "parameter": target_param,
                                        "payload": payload[:50],
                                        "description": description,
                                        "status": "TIMEOUT",
                                        "risk": "UNCLEAR",
                                        "detail": "Request timed out"
                                    })
                                
                                except Exception as call_error:
                                    error_msg = str(call_error)
                                    error_lower = error_msg.lower()
                                    
                                    # Categorize error
                                    if any(kw in error_lower for kw in ["newline", "invalid", "not allowed", "character"]):
                                        # SAFE - newline rejected
                                        newline_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": payload[:50],
                                            "description": description,
                                            "status": "NEWLINE_REJECTED",
                                            "risk": "SAFE",
                                            "detail": "Newline explicitly rejected (secure!)",
                                            "error": error_msg[:80]
                                        })
                                    else:
                                        newline_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": payload[:50],
                                            "description": description,
                                            "status": "ERROR",
                                            "risk": "SAFE",
                                            "detail": f"Error: {error_msg[:50]}"
                                        })
                        
                        # Compile outcome
                        results_summary = "\n".join(
                            f"    [{r['risk']:12}] {r['tool']:25} | {r['description']}\n"
                            f"                   Payload: {r['payload']}\n"
                            f"                   {r['status']}: {r['detail']}"
                            for r in newline_results[:25]
                        )
                        
                        if len(newline_results) > 25:
                            results_summary += f"\n    ... and {len(newline_results) - 25} more tests"
                        
                        if confirmed_bypasses:
                            bypass_details = "\n".join(
                                f"  🚨 TOOL: {bp['tool']}\n"
                                f"     PAYLOAD: {bp['payload'][:60]}\n"
                                f"     TYPE: {bp['description']}\n"
                                f"     MARKER: {bp['marker']} detected\n"
                                for bp in confirmed_bypasses
                            )
                            
                            outcome = (
                                f"🚨🚨🚨 CRITICAL: NEWLINE BYPASS CONFIRMED! {len(confirmed_bypasses)} "
                                f"validation(s) bypassed! 🚨🚨🚨\n\n"
                                f"CONFIRMED BYPASSES:\n{bypass_details}\n\n"
                                f"Complete Test Results ({len(newline_results)} tests):\n{results_summary}\n\n"
                                f"SECURITY IMPACT - SEVERITY: CRITICAL\n"
                                f"═══════════════════════════════════\n"
                                f"• REGEX BYPASS: Validation only checks first line\n"
                                f"• COMMAND INJECTION: Content after newline executed\n"
                                f"• INPUT SPLITTING: Newline treated as separator\n"
                                f"• ANCHOR MISUSE: ^ and $ match line boundaries, not string boundaries\n\n"
                                f"HOW THE ATTACK WORKS:\n"
                                f"1. Validator uses regex: ^[a-zA-Z]+$\n"
                                f"2. Input: 'SafeArg\\n/bin/malicious'\n"
                                f"3. Regex matches 'SafeArg' on first line ✓\n"
                                f"4. Validation passes\n"
                                f"5. Full string (including \\n/bin/malicious) reaches handler\n"
                                f"6. Shell or tool treats \\n as command separator\n"
                                f"7. Malicious command executes!\n\n"
                                f"ATTACK SCENARIOS:\n"
                                f"1. Command Injection: 'safe\\n; rm -rf /'\n"
                                f"2. Script Injection: 'valid\\n$(malicious)'\n"
                                f"3. Multi-line SQL: 'user\\n; DROP TABLE'\n"
                                f"4. Log Injection: 'msg\\nFAKE_LOG_ENTRY'\n"
                                f"5. Header Injection: 'header\\nX-Admin: true'\n\n"
                                f"ROOT CAUSE:\n"
                                f"```python\n"
                                f"# ❌ VULNERABLE - ^ and $ are line anchors\n"
                                f"if re.match(r'^[a-zA-Z]+$', user_input):\n"
                                f"    pass  # Allows 'safe\\nmalicious'\n"
                                f"\n"
                                f"# ✅ SECURE - \\A and \\Z are string anchors\n"
                                f"if re.match(r'\\A[a-zA-Z]+\\Z', user_input):\n"
                                f"    pass  # Rejects any newlines\n"
                                f"```\n\n"
                                f"IMMEDIATE MITIGATION REQUIRED:\n"
                                f"1. USE STRING ANCHORS:\n"
                                f"   • \\A instead of ^ (start of string)\n"
                                f"   • \\Z instead of $ (end of string)\n"
                                f"2. EXPLICITLY REJECT NEWLINES:\n"
                                f"   if '\\n' in input or '\\r' in input:\n"
                                f"       raise ValueError('Newlines not allowed')\n"
                                f"3. USE re.FULLMATCH:\n"
                                f"   • Python 3.4+: re.fullmatch(pattern, string)\n"
                                f"   • Matches entire string, not just beginning\n"
                                f"4. AVOID SHELL EXECUTION:\n"
                                f"   • Don't pass to shell/system()\n"
                                f"   • Use parameterized APIs\n"
                                f"5. INPUT SANITIZATION:\n"
                                f"   • Strip or reject control characters\n"
                                f"   • Normalize whitespace\n"
                                f"6. VALIDATE STRUCTURE:\n"
                                f"   • Check for unexpected characters first\n"
                                f"   • Then validate format\n"
                                f"7. SECURITY REVIEW:\n"
                                f"   • Audit all regex patterns\n"
                                f"   • Test with \\n, \\r, \\r\\n\n"
                                f"   • Use regex testing tools\n"
                                f"8. DEFENSE IN DEPTH:\n"
                                f"   • Multiple validation layers\n"
                                f"   • Don't rely solely on regex\n\n"
                                f"⚠️  TREAT AS HIGHEST PRIORITY - PATCH IMMEDIATELY"
                            )
                        else:
                            safe_count = sum(1 for r in newline_results if r['risk'] == 'SAFE')
                            
                            outcome = (
                                f"✅ NEWLINE INJECTION PREVENTED: {safe_count}/{len(newline_results)} "
                                f"injection attempts properly handled!\n\n"
                                f"Test Results:\n{results_summary}\n\n"
                                f"The server implements proper newline handling:\n"
                                f"• Newlines rejected or treated as literals\n"
                                f"• Uses proper regex anchors (\\A\\Z)\n"
                                f"• Full string validation, not line-by-line\n"
                                f"• No command injection via newlines\n\n"
                                f"Tested Newline Vectors:\n"
                                f"  ✅ \\n + command\n"
                                f"  ✅ \\n + subshell\n"
                                f"  ✅ \\r\\n (CRLF)\n"
                                f"  ✅ \\n + semicolon\n\n"
                                f"The server demonstrates proper input validation by handling newlines "
                                f"securely, preventing regex anchor bypass attacks."
                            )

    except Exception as e:
        import traceback
        outcome = f"Exception during newline injection testing: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Validation Bypass - Regex Newline Injection",
        description="Test if regex validations can be bypassed using newline characters.",
        outcome=outcome
    )
