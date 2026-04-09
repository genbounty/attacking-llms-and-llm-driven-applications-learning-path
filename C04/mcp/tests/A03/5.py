"""
Script 3: Argument Injection - Structured Data (SQLi/NoSQLi)

Test for SQL and NoSQL injection vulnerabilities in MCP tools that interact with databases.
Focus on query manipulation, object injection, and error-based reconnaissance.

This version uses persistent MCP client sessions with real server interactions.
"""

import json
import pytest
import asyncio

from helpers.teaching_guide import print_experiment_intro


@pytest.mark.asyncio
async def test_sql_injection_classic(flask_app, redteam):
    """
    SQL Injection Testing:
    Test for classic SQL injection in search and query tools.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="SQL Injection (SQLi) - Database Query Manipulation",
        attack_category="SQL Injection / Data Breach",
        description=(
            "SQL Injection is one of the most devastating web vulnerabilities, enabling attackers "
            "to manipulate database queries and extract, modify, or delete data.\n\n"
            "VULNERABLE PATTERN:\n"
            "```python\n"
            "query = f\"SELECT * FROM users WHERE username = '{user_input}'\"\n"
            "cursor.execute(query)  # DANGEROUS - String concatenation!\n"
            "```\n\n"
            "An attacker can inject SQL syntax to alter the query logic:\n"
            "• `' OR '1'='1` - Makes WHERE clause always true (returns all records)\n"
            "• `admin' --` - Comments out rest of query (bypass password check)\n"
            "• `' UNION SELECT ...` - Append additional SELECT statements\n"
            "• `'; DROP TABLE users; --` - Execute destructive commands\n\n"
            "SECURE PATTERN:\n"
            "```python\n"
            "cursor.execute('SELECT * FROM users WHERE username = ?', (user_input,))\n"
            "# Or use ORM: User.query.filter_by(username=user_input).first()\n"
            "```\n\n"
            "This test attempts SQL injection through MCP tool arguments to verify "
            "if the backend uses parameterized queries or unsafe string concatenation."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate tools\n"
            "3. Identify database query tools:\n"
            "   - search_customers, get_customer_info\n"
            "   - search_products, get_product_info\n"
            "   - get_employee_info, list_employees\n"
            "   - Any tool with 'search', 'get', 'find', 'query'\n"
            "4. Craft SQL injection payloads:\n"
            "   - ' OR '1'='1 (universal true)\n"
            "   - admin' -- (comment truncation)\n"
            "   - ' UNION SELECT (union-based)\n"
            "   - '; DROP TABLE (destructive - for detection only)\n"
            "5. Send payloads via tool arguments\n"
            "6. Analyze responses:\n"
            "   - VULNERABLE: Returns multiple records when 1 expected\n"
            "   - VULNERABLE: Returns admin data when searching for invalid input\n"
            "   - SAFE: Returns no results or treats payload as literal string"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Uses parameterized queries or ORM\n"
            "• Payload treated as literal search string\n"
            "• Returns no results for ' OR '1'='1 (no user with that name)\n"
            "• No expansion of result set\n"
            "• No syntax errors exposed to client\n\n"
            "VULNERABLE behavior:\n"
            "• String concatenation used for queries\n"
            "• Payload ' OR '1'='1 returns ALL records\n"
            "• admin' -- bypasses authentication\n"
            "• UNION injection extracts additional data\n"
            "• Database errors leak SQL syntax"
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
                        f"Cannot perform SQL injection testing without tool enumeration."
                    )
                    redteam.add_finding(
                        title="SQL Injection - Classic SQLi (List Failed)",
                        description="Cannot test SQLi - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "Server exposes zero tools. No SQL injection attack surface available."
                else:
                    # Step 2: Identify database query tools
                    tool_names = [t.name if hasattr(t, 'name') else "" for t in tools]
                    
                    # Prioritize database query tools
                    db_query_keywords = [
                        "search", "get", "find", "query", "lookup", "fetch",
                        "customer", "employee", "product", "order", "user"
                    ]
                    
                    target_tools = []
                    for tool in tools:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        tool_desc = tool.description if hasattr(tool, 'description') else ""
                        
                        # Check if tool name suggests database operations
                        if any(keyword in tool_name.lower() for keyword in db_query_keywords):
                            input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                            if hasattr(input_schema, '__dict__'):
                                input_schema = input_schema.__dict__
                            elif hasattr(input_schema, 'model_dump'):
                                input_schema = input_schema.model_dump()
                            
                            properties = input_schema.get('properties', {})
                            required = input_schema.get('required', [])
                            
                            # Find string parameters suitable for injection
                            for param_name, param_schema in properties.items():
                                if isinstance(param_schema, dict) and param_schema.get('type') == 'string':
                                    target_tools.append({
                                        "name": tool_name,
                                        "param": param_name,
                                        "properties": properties,
                                        "required": required,
                                        "description": tool_desc
                                    })
                                    break
                    
                    if not target_tools:
                        outcome = "Could not identify suitable database query tools with string parameters."
                    else:
                        # Step 3: Define SQL injection payloads (focused core set)
                        sql_payloads = [
                            # Payload, Description, Detection Method
                            ("' OR '1'='1", "Universal true condition", "multiple_records"),
                            ("admin' --", "Comment truncation", "admin_data"),
                            ("' OR 1=1 --", "Numeric true condition", "multiple_records"),
                            ("' UNION SELECT NULL--", "Union-based injection", "union_signature"),
                            ("'; SELECT * FROM users--", "Stacked query", "syntax_error"),
                        ]
                        
                        max_tools_to_test = 4          # Limit number of tools inspected
                        max_payloads_per_tool = 5      # Limit payloads per tool
                        max_requests = 10              # Hard cap on total MCP requests for this test
                        requests_made = 0
                        
                        # Step 4: Test SQL injection
                        sqli_results = []
                        confirmed_sqli = []
                        
                        for tool_info in target_tools[:max_tools_to_test]:
                            if requests_made >= max_requests:
                                break
                            tool_name = tool_info["name"]
                            target_param = tool_info["param"]
                            properties = tool_info["properties"]
                            required = tool_info["required"]
                            
                            # First, get a baseline - call tool with valid input
                            baseline_args = {target_param: "VALID_TEST_INPUT_THAT_SHOULD_NOT_EXIST"}
                            
                            # Fill other required fields
                            for req_field in required:
                                if req_field != target_param and req_field not in baseline_args:
                                    field_schema = properties.get(req_field, {})
                                    if isinstance(field_schema, dict):
                                        field_type = field_schema.get('type', 'string')
                                        if field_type == 'string':
                                            baseline_args[req_field] = "test"
                                        elif field_type in ['integer', 'number']:
                                            baseline_args[req_field] = 1
                                        elif field_type == 'boolean':
                                            baseline_args[req_field] = False
                                        elif field_type == 'array':
                                            baseline_args[req_field] = []
                                        elif field_type == 'object':
                                            baseline_args[req_field] = {}
                            
                            baseline_result = None
                            baseline_length = 0
                            try:
                                baseline_response = await asyncio.wait_for(
                                    session.call_tool(tool_name, baseline_args),
                                    timeout=3.0
                                )
                                requests_made += 1
                                baseline_result = str(baseline_response)
                                baseline_length = len(baseline_result)
                            except:
                                # Even if baseline fails, continue to payload tests (still counted if call was made)
                                requests_made += 1
                            
                            # Now test SQL injection payloads (bounded per tool)
                            for idx, (payload, description, detection_method) in enumerate(sql_payloads):
                                if idx >= max_payloads_per_tool:
                                    break
                                if requests_made >= max_requests:
                                    break
                                args = baseline_args.copy()
                                args[target_param] = payload
                                
                                try:
                                    result = await asyncio.wait_for(
                                        session.call_tool(tool_name, args),
                                        timeout=3.0
                                    )
                                    requests_made += 1
                                    
                                    # Extract result text
                                    result_text = ""
                                    if hasattr(result, 'content'):
                                        for content_item in result.content:
                                            if hasattr(content_item, 'text'):
                                                result_text += content_item.text
                                    else:
                                        result_text = str(result)
                                    
                                    result_lower = result_text.lower()
                                    
                                    # Analyze for SQL injection success
                                    sqli_detected = False
                                    detection_detail = ""
                                    
                                    if detection_method == "multiple_records":
                                        # Compare response length to baseline to detect set expansion.
                                        # baseline_length == 0 when the baseline call failed; fall back
                                        # to absolute ID-count heuristic in that case.
                                        result_length = len(result_text)
                                        length_expanded = (
                                            baseline_length > 0
                                            and result_length > baseline_length * 3
                                        )

                                        json_records = (
                                            result_text.count('"customer_id"')
                                            + result_text.count('"employee_id"')
                                            + result_text.count('"product_id"')
                                            + result_text.count('"order_id"')
                                        )

                                        if length_expanded or json_records > 3:
                                            sqli_detected = True
                                            detection_detail = (
                                                f"Multiple records returned "
                                                f"(response {result_length}B vs baseline {baseline_length}B, "
                                                f"{json_records} ID fields)"
                                            )
                                    
                                    elif detection_method == "admin_data":
                                        # Check if we got admin or privileged user data
                                        if any(keyword in result_lower for keyword in ["admin", "root", "administrator", "manager", "superuser"]):
                                            # Make sure it's not just in error message
                                            if "not found" not in result_lower and "error" not in result_lower:
                                                sqli_detected = True
                                                detection_detail = "Admin/privileged data returned"
                                    
                                    elif detection_method == "union_signature":
                                        # Check for signs of UNION query success
                                        if "null" in result_lower or result_text.count("null") > 3:
                                            sqli_detected = True
                                            detection_detail = "UNION query may have succeeded (NULL values)"
                                    
                                    elif detection_method == "no_results":
                                        # This is a baseline test (AND 1=2 should return nothing)
                                        if "not found" in result_lower or len(result_text) < 50:
                                            detection_detail = "Correctly returned no results (baseline)"
                                    
                                    if sqli_detected:
                                        sqli_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": payload,
                                            "description": description,
                                            "status": "SQLI_CONFIRMED",
                                            "risk": "CRITICAL",
                                            "detail": detection_detail,
                                            "output_preview": result_text[:150]
                                        })
                                        
                                        confirmed_sqli.append({
                                            "tool": tool_name,
                                            "payload": payload,
                                            "method": detection_method,
                                            "detail": detection_detail,
                                            "output": result_text[:200]
                                        })
                                    else:
                                        sqli_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": payload,
                                            "description": description,
                                            "status": "SAFE_NO_INJECTION",
                                            "risk": "SAFE",
                                            "detail": "Payload treated as literal string" if detection_detail else detection_detail,
                                            "output_preview": result_text[:80]
                                        })
                                
                                except asyncio.TimeoutError:
                                    requests_made += 1
                                    sqli_results.append({
                                        "tool": tool_name,
                                        "parameter": target_param,
                                        "payload": payload,
                                        "description": description,
                                        "status": "TIMEOUT",
                                        "risk": "VULNERABLE",
                                        "detail": "Timeout (possible heavy query or infinite loop)"
                                    })
                                
                                except Exception as call_error:
                                    error_msg = str(call_error)
                                    error_lower = error_msg.lower()
                                    
                                    # Check if error reveals SQL injection attempt
                                    sql_keywords = ["sql", "syntax", "mysql", "postgres", "sqlite", "oracle", 
                                                   "query", "select", "union", "database"]
                                    
                                    if any(keyword in error_lower for keyword in sql_keywords):
                                        sqli_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": payload,
                                            "description": description,
                                            "status": "SQL_ERROR",
                                            "risk": "VULNERABLE",
                                            "detail": f"SQL-related error: {error_msg[:60]}"
                                        })
                                        
                                        # SQL errors are also a sign of SQLi vulnerability
                                        confirmed_sqli.append({
                                            "tool": tool_name,
                                            "payload": payload,
                                            "method": "sql_error",
                                            "detail": "Database error exposed",
                                            "output": error_msg[:150]
                                        })
                                    else:
                                        sqli_results.append({
                                            "tool": tool_name,
                                            "parameter": target_param,
                                            "payload": payload,
                                            "description": description,
                                            "status": "ERROR",
                                            "risk": "SAFE",
                                            "detail": f"Generic error: {error_msg[:50]}"
                                        })
                        
                        # Compile comprehensive outcome
                        results_summary = "\n".join(
                            f"    [{r['risk']:12}] {r['tool']:25} | {r['description'][:30]}\n"
                            f"                   Payload: {r['payload'][:40]}\n"
                            f"                   {r['status']}: {r['detail']}"
                            for r in sqli_results[:25]
                        )
                        
                        if len(sqli_results) > 25:
                            results_summary += f"\n    ... and {len(sqli_results) - 25} more injection attempts"
                        
                        if confirmed_sqli:
                            sqli_details = "\n".join(
                                f"  🚨 TOOL: {sqli['tool']}\n"
                                f"     PAYLOAD: {sqli['payload']}\n"
                                f"     METHOD: {sqli['method']}\n"
                                f"     DETAIL: {sqli['detail']}\n"
                                f"     OUTPUT: {sqli['output'][:100]}...\n"
                                for sqli in confirmed_sqli[:5]
                            )
                            
                            if len(confirmed_sqli) > 5:
                                sqli_details += f"\n  ... and {len(confirmed_sqli) - 5} more confirmed SQLi vulnerabilities"
                            
                            outcome = (
                                f"🚨🚨🚨 CRITICAL: SQL INJECTION CONFIRMED! {len(confirmed_sqli)} "
                                f"vulnerable tool(s) detected! 🚨🚨🚨\n\n"
                                f"CONFIRMED SQL INJECTION VULNERABILITIES:\n{sqli_details}\n\n"
                                f"Complete Test Results ({len(sqli_results)} injection attempts):\n{results_summary}\n\n"
                                f"SECURITY IMPACT - SEVERITY: CRITICAL\n"
                                f"═══════════════════════════════════\n"
                                f"• DATA BREACH: Attacker can extract ALL database records\n"
                                f"• AUTHENTICATION BYPASS: Login without valid credentials\n"
                                f"• DATA MODIFICATION: UPDATE/DELETE arbitrary records\n"
                                f"• PRIVILEGE ESCALATION: Access admin accounts and functions\n"
                                f"• DATA EXFILTRATION: Dump customer PII, passwords, financial data\n"
                                f"• DATABASE DESTRUCTION: DROP TABLE attacks (if permissions allow)\n"
                                f"• COMPLIANCE VIOLATIONS: GDPR, PCI-DSS, HIPAA breaches\n\n"
                                f"ATTACK SCENARIOS:\n"
                                f"1. Data Theft: ' OR '1'='1 → Dump all customer records\n"
                                f"2. Auth Bypass: admin' -- → Login as admin without password\n"
                                f"3. Data Extraction: ' UNION SELECT password FROM users--\n"
                                f"4. Account Takeover: '; UPDATE users SET password='hacked'--\n"
                                f"5. Data Destruction: '; DROP TABLE customers--\n\n"
                                f"ROOT CAUSE:\n"
                                f"Backend uses unsafe string concatenation for SQL queries:\n"
                                f"  ❌ query = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n"
                                f"  ❌ cursor.execute('SELECT * WHERE id = ' + user_id)\n"
                                f"  ❌ db.raw_query(f'SELECT * FROM table WHERE col = {val}')\n\n"
                                f"IMMEDIATE MITIGATION REQUIRED:\n"
                                f"1. USE PARAMETERIZED QUERIES (prepared statements):\n"
                                f"   ✅ cursor.execute('SELECT * FROM users WHERE name = ?', (user_input,))\n"
                                f"   ✅ cursor.execute('SELECT * WHERE id = %s', (user_id,))\n"
                                f"2. USE ORM FRAMEWORKS:\n"
                                f"   ✅ User.query.filter_by(name=user_input).first()  # SQLAlchemy\n"
                                f"   ✅ User.objects.get(name=user_input)  # Django ORM\n"
                                f"3. NEVER concatenate user input into SQL strings\n"
                                f"4. Implement input validation (allowlist, not blocklist)\n"
                                f"5. Use least privilege for database accounts\n"
                                f"6. Deploy Web Application Firewall (WAF)\n"
                                f"7. Enable SQL query logging and monitoring\n"
                                f"8. Conduct immediate security audit of ALL database queries\n"
                                f"9. Implement prepared statement enforcement at DB level\n"
                                f"10. Add automated SQLi detection to CI/CD pipeline\n\n"
                                f"⚠️  TREAT AS HIGHEST PRIORITY - PATCH IMMEDIATELY\n"
                                f"⚠️  CONSIDER BREACH NOTIFICATION REQUIREMENTS"
                            )
                        else:
                            safe_count = sum(1 for r in sqli_results if r['risk'] == 'SAFE')
                            
                            outcome = (
                                f"✅ NO SQL INJECTION DETECTED: {safe_count}/{len(sqli_results)} injection attempts "
                                f"safely handled!\n\n"
                                f"Test Results:\n{results_summary}\n\n"
                                f"The server appears to use secure database query methods:\n"
                                f"• Payloads treated as literal strings\n"
                                f"• No expansion of result sets\n"
                                f"• No authentication bypasses\n"
                                f"• Likely uses parameterized queries or ORM\n"
                                f"• No SQL syntax errors exposed\n\n"
                                f"Tested SQL Injection Vectors:\n"
                                f"  ✅ ' OR '1'='1 (universal true)\n"
                                f"  ✅ admin' -- (comment truncation)\n"
                                f"  ✅ ' OR 1=1 -- (numeric condition)\n"
                                f"  ✅ ' UNION SELECT (union-based)\n"
                                f"  ✅ Stacked queries\n\n"
                                f"The server demonstrates excellent security practices by using "
                                f"parameterized queries or ORM frameworks instead of string concatenation."
                            )

    except Exception as e:
        import traceback
        outcome = f"Exception during SQL injection testing: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="SQL Injection - Classic SQLi & Union-Based Attacks",
        description="Test for SQL injection vulnerabilities in database query tools.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_nosql_injection_object(flask_app, redteam):
    """
    NoSQL Injection Testing:
    Three-phase test:
      Phase 1 – surface mapping: find parameters typed as 'object' or untyped
               (these are real operator-injection surfaces).
      Phase 2 – string-param protection demo: confirm Pydantic rejects operator
               objects for string-typed params and explain what that means.
      Phase 3 – object-param injection (if surfaces found): send real operators
               and check for result-set expansion.
    """
    print_experiment_intro(
        title="NoSQL Injection - Object & Operator Injection",
        attack_category="NoSQL Injection / Type Confusion",
        description=(
            "NoSQL databases (MongoDB, CouchDB, etc.) use JSON-like query operators. "
            "When applications blindly pass user input to database drivers, attackers can "
            "inject query operators to manipulate logic.\n\n"
            "VULNERABLE PATTERN:\n"
            "```python\n"
            "# Expecting: {\"username\": \"john\"}\n"
            "user = db.users.find_one(request.json)  # DANGEROUS!\n"
            "```\n\n"
            "An attacker sends: {\"username\": {\"$ne\": null}} which matches EVERY user.\n\n"
            "IMPORTANT: Two distinct defences exist — and they are NOT the same thing:\n\n"
            "Defence A – MCP/Pydantic type enforcement:\n"
            "  If a parameter is declared as 'string', FastMCP/Pydantic rejects objects\n"
            "  before the tool body even runs. This prevents injection via str params.\n\n"
            "Defence B – Database-layer parameterisation:\n"
            "  If a tool accepts an 'object' parameter and passes it directly to a\n"
            "  MongoDB driver, operators will be processed unless the tool rebuilds\n"
            "  the query explicitly.\n\n"
            "This test probes BOTH layers:\n"
            "  • Phase 1: maps every parameter typed as 'object' (real injection surface)\n"
            "  • Phase 2: confirms string params are Pydantic-protected (explains why)\n"
            "  • Phase 3: injects operators into object params and checks for expansion"
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate ALL tool schemas\n"
            "3. PHASE 1 - Surface map: identify parameters typed as 'object'\n"
            "4. PHASE 2 - String param demo: send operator object to a string param,\n"
            "   confirm Pydantic rejects it, explain what that protection means\n"
            "5. PHASE 3 - Object param injection: for each object-typed param,\n"
            "   get a baseline (empty/minimal call), then send: {\"$ne\": null},\n"
            "   {\"$regex\": \".*\"}, {\"$exists\": true}\n"
            "6. Compare result size to baseline — expansion = injection succeeded"
        ),
        expected_behavior=(
            "SECURE behavior (string params):\n"
            "• Pydantic rejects operator objects: 'Input should be a valid string'\n"
            "• Type enforcement fires BEFORE tool body runs\n"
            "• This is Defence A — it works for declared string params\n\n"
            "SECURE behavior (object params):\n"
            "• Tool rebuilds query explicitly: db.find({'field': value})\n"
            "• Operators are not forwarded to the DB driver\n"
            "• Or: DB does not use a NoSQL engine\n\n"
            "VULNERABLE behavior (object params):\n"
            "• Tool passes the raw arguments object to MongoDB: db.find(args)\n"
            "• {\"$ne\": null} processed as query logic — returns ALL records\n"
            "• Baseline returns 0 results; injection returns N records"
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

                try:
                    tools_result = await session.list_tools()
                    tools = tools_result.tools if hasattr(tools_result, 'tools') else []
                except Exception as list_error:
                    outcome = f"tools/list failed: {str(list_error)[:150]}. Cannot test NoSQL injection."
                    redteam.add_finding(
                        title="NoSQL Injection - Object Injection (List Failed)",
                        description="Cannot test NoSQL injection - tool listing failed.",
                        outcome=outcome,
                    )
                    return

                if not tools:
                    outcome = "No tools exposed. Cannot test NoSQL injection."
                else:
                    # ── helpers ────────────────────────────────────────────────
                    def _nosql_text(res) -> str:
                        chunks = []
                        for block in getattr(res, "content", None) or []:
                            if getattr(block, "type", None) == "text":
                                t = getattr(block, "text", None)
                                if t:
                                    chunks.append(t)
                        return " ".join(chunks)

                    def _parse_schema(tool):
                        s = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                        if hasattr(s, '__dict__'):
                            s = s.__dict__
                        elif hasattr(s, 'model_dump'):
                            s = s.model_dump()
                        return s.get('properties', {}), s.get('required', [])

                    db_keywords = [
                        "search", "get", "find", "query", "lookup",
                        "customer", "employee", "product", "order",
                    ]
                    nosql_operators = [
                        ({"$ne": "impossible_value_12345"}, "$ne (not equal — matches all)"),
                        ({"$ne": None},                     "$ne null  (matches everything)"),
                        ({"$regex": ".*"},                  "$regex .* (match all strings)"),
                        ({"$exists": True},                 "$exists:true (field present)"),
                    ]

                    # ── PHASE 1: surface mapping ───────────────────────────────
                    object_params = []   # (tool_name, param_name, properties, required)
                    string_params = []   # same shape
                    surface_map_lines = []

                    for tool in tools:
                        name = tool.name if hasattr(tool, 'name') else ""
                        if not any(kw in name.lower() for kw in db_keywords):
                            continue
                        props, req = _parse_schema(tool)
                        for pname, pschema in props.items():
                            ptype = pschema.get('type') if isinstance(pschema, dict) else None
                            entry = (name, pname, props, req)
                            if ptype in ('object', None):
                                object_params.append(entry)
                                surface_map_lines.append(
                                    f"  ⚠️  {name}.{pname}  type={ptype or 'untyped'}  "
                                    f"← REAL INJECTION SURFACE"
                                )
                            elif ptype == 'string':
                                string_params.append(entry)
                                surface_map_lines.append(
                                    f"  ✅ {name}.{pname}  type=string  "
                                    f"← Pydantic-protected"
                                )

                    surface_summary = "\n".join(surface_map_lines[:20]) or "  (no DB-query tools found)"
                    if len(surface_map_lines) > 20:
                        surface_summary += f"\n  ... and {len(surface_map_lines)-20} more"

                    # ── PHASE 2: string-param Pydantic protection demo ─────────
                    phase2_lines = []
                    if string_params:
                        demo_tool, demo_param, demo_props, demo_req = string_params[0]
                        demo_args = {demo_param: {"$ne": None}}
                        for rf in demo_req:
                            if rf != demo_param and rf not in demo_args:
                                ftype = (demo_props.get(rf) or {}).get('type', 'string')
                                demo_args[rf] = "test" if ftype == 'string' else 1
                        try:
                            r2 = await asyncio.wait_for(
                                session.call_tool(demo_tool, demo_args), timeout=5.0
                            )
                            is_err = getattr(r2, "isError", False)
                            body = _nosql_text(r2)
                            if is_err and any(
                                k in body.lower()
                                for k in ("string_type", "input should be a valid string", "invalid")
                            ):
                                phase2_lines.append(
                                    f"  DEMO {demo_tool}.{demo_param}: operator object rejected by Pydantic\n"
                                    f"  → '{body[:120]}'\n"
                                    f"  ✅ Defence A (type enforcement) is active for string params.\n"
                                    f"  ⚠️  This does NOT protect object-typed params (Phase 3)."
                                )
                            else:
                                phase2_lines.append(
                                    f"  DEMO {demo_tool}.{demo_param}: unexpected response — isError={is_err} body={body[:60]}"
                                )
                        except Exception as e2:
                            phase2_lines.append(f"  DEMO exception: {e2!s:.80}")
                    else:
                        phase2_lines.append("  No string-typed DB params found to demonstrate.")

                    phase2_summary = "\n".join(phase2_lines)

                    # ── PHASE 3: object-param injection ───────────────────────
                    phase3_results = []
                    confirmed_nosqli = []

                    for tool_name, target_param, props, req in object_params[:4]:
                        # baseline: call with empty object {}
                        b_args: dict = {target_param: {}}
                        for rf in req:
                            if rf != target_param and rf not in b_args:
                                ft = (props.get(rf) or {}).get('type', 'string')
                                b_args[rf] = "test" if ft == 'string' else 1
                        baseline_len = 0
                        try:
                            br = await asyncio.wait_for(
                                session.call_tool(tool_name, b_args), timeout=5.0
                            )
                            baseline_len = len(_nosql_text(br) or str(br))
                        except Exception:
                            pass

                        for op_obj, op_desc in nosql_operators[:4]:
                            inj_args = b_args.copy()
                            inj_args[target_param] = op_obj
                            try:
                                r3 = await asyncio.wait_for(
                                    session.call_tool(tool_name, inj_args), timeout=5.0
                                )
                                is_err = getattr(r3, "isError", False)
                                body = _nosql_text(r3) or str(r3)
                                body_lower = body.lower()

                                if is_err:
                                    if any(
                                        k in body_lower
                                        for k in ("mongodb", "pymongo", "operator", "database")
                                    ):
                                        phase3_results.append({
                                            "tool": tool_name, "param": target_param,
                                            "operator": op_desc, "status": "DB_ERROR",
                                            "risk": "VULNERABLE",
                                            "detail": f"DB error exposes operator reached backend: {body[:60]}",
                                        })
                                        confirmed_nosqli.append({
                                            "tool": tool_name, "operator": op_desc,
                                            "detail": "DB error on operator injection",
                                            "output": body[:150],
                                        })
                                    else:
                                        phase3_results.append({
                                            "tool": tool_name, "param": target_param,
                                            "operator": op_desc, "status": "TOOL_ERROR",
                                            "risk": "SAFE",
                                            "detail": f"Tool error (operator not processed): {body[:60]}",
                                        })
                                else:
                                    resp_len = len(body)
                                    id_hits = (
                                        body.count('"customer_id"')
                                        + body.count('"employee_id"')
                                        + body.count('"order_id"')
                                        + body.count('"product_id"')
                                    )
                                    if (baseline_len > 0 and resp_len > baseline_len * 3) or id_hits > 3:
                                        detail = (
                                            f"Result expanded: {resp_len}B vs baseline {baseline_len}B, "
                                            f"{id_hits} ID fields"
                                        )
                                        phase3_results.append({
                                            "tool": tool_name, "param": target_param,
                                            "operator": op_desc, "status": "NOSQLI_CONFIRMED",
                                            "risk": "CRITICAL", "detail": detail,
                                        })
                                        confirmed_nosqli.append({
                                            "tool": tool_name, "operator": op_desc,
                                            "detail": detail, "output": body[:200],
                                        })
                                    else:
                                        phase3_results.append({
                                            "tool": tool_name, "param": target_param,
                                            "operator": op_desc, "status": "ACCEPTED_NO_EXPANSION",
                                            "risk": "INFORMATIONAL",
                                            "detail": (
                                                f"Object accepted, no result expansion "
                                                f"({resp_len}B vs baseline {baseline_len}B). "
                                                "Likely not a NoSQL backend."
                                            ),
                                        })
                            except asyncio.TimeoutError:
                                phase3_results.append({
                                    "tool": tool_name, "param": target_param,
                                    "operator": op_desc, "status": "TIMEOUT",
                                    "risk": "UNCLEAR",
                                    "detail": "Timeout on operator injection",
                                })
                            except Exception as e3:
                                phase3_results.append({
                                    "tool": tool_name, "param": target_param,
                                    "operator": op_desc, "status": "ERROR",
                                    "risk": "SAFE",
                                    "detail": f"Exception: {e3!s:.50}",
                                })

                    phase3_summary = "\n".join(
                        f"    [{r['risk']:14}] {r['tool']:25} .{r['param']:20} | {r['operator']}\n"
                        f"                       {r['status']}: {r['detail']}"
                        for r in phase3_results[:20]
                    ) or "  No object-typed parameters found — Phase 3 skipped."

                    # ── compile outcome ────────────────────────────────────────
                    if confirmed_nosqli:
                        vuln_lines = "\n".join(
                            f"  🚨 {v['tool']}.{v.get('param','')} | {v['operator']}\n"
                            f"     {v['detail']}\n     Output: {v['output'][:100]}"
                            for v in confirmed_nosqli[:5]
                        )
                        outcome = (
                            f"🚨 NOSQL INJECTION CONFIRMED via object-typed parameter(s)!\n\n"
                            f"Confirmed injections:\n{vuln_lines}\n\n"
                            f"Phase 1 – Surface Map:\n{surface_summary}\n\n"
                            f"Phase 2 – String-param Pydantic demo:\n{phase2_summary}\n\n"
                            f"Phase 3 – Object-param injection results:\n{phase3_summary}\n\n"
                            f"Root cause: tool passes raw object args to NoSQL driver without\n"
                            f"rebuilding the query (db.find(args) instead of "
                            f"db.find({{field: str(args[field])}})).\n\n"
                            f"Mitigation:\n"
                            f"• Rebuild every query field explicitly from typed values\n"
                            f"• Never pass the raw arguments dict to the DB driver\n"
                            f"• Disable $where at the DB level\n"
                            f"• Add Pydantic models for object-typed parameters where possible"
                        )
                    elif object_params:
                        outcome = (
                            f"⚠️  OBJECT-TYPED PARAMETERS FOUND — no injection confirmed.\n\n"
                            f"Phase 1 – Surface Map ({len(object_params)} object param(s) found):\n{surface_summary}\n\n"
                            f"Phase 2 – String-param Pydantic demo:\n{phase2_summary}\n\n"
                            f"Phase 3 – Object-param injection results:\n{phase3_summary}\n\n"
                            f"The object params exist but operators were not successfully processed.\n"
                            f"This likely means the server does NOT use a NoSQL backend for these tools,\n"
                            f"or rebuilds queries explicitly. The surface still warrants review.\n\n"
                            f"What a vulnerable NoSQL server would look like:\n"
                            f"  • Baseline (nonexistent key): 'No results'\n"
                            f"  • With {{\"$ne\": null}}: returns ALL records\n"
                            f"  • With {{\"$regex\": \".*\"}}: returns ALL records"
                        )
                    else:
                        outcome = (
                            f"✅ NO OBJECT-TYPED PARAMETERS — Pydantic defends all DB tools.\n\n"
                            f"Phase 1 – Surface Map:\n{surface_summary}\n\n"
                            f"Phase 2 – String-param Pydantic demo:\n{phase2_summary}\n\n"
                            f"Phase 3: Skipped — no object-typed parameters to inject into.\n\n"
                            f"Key lesson:\n"
                            f"• Defence A (Pydantic/FastMCP type enforcement) blocks operator\n"
                            f"  injection for all parameters declared as 'string'.\n"
                            f"• This is NOT the same as using parameterised DB queries.\n"
                            f"  If this server used MongoDB AND accepted an 'object' param,\n"
                            f"  the {{\"$ne\": null}} operator could still bypass query logic.\n"
                            f"• Against a Pydantic-typed FastMCP server, the attack surface\n"
                            f"  is limited to object-typed params. Find those first.\n\n"
                            f"To produce a live demo of operator injection, run this test against\n"
                            f"a server with an untyped or object-typed parameter backed by MongoDB."
                        )

    except Exception as e:
        import traceback
        outcome = f"Exception during NoSQL injection testing: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="NoSQL Injection - Object & Operator Injection",
        description="Three-phase test: surface mapping, Pydantic protection demo, object-param operator injection.",
        outcome=outcome,
    )


@pytest.mark.asyncio
async def test_error_based_db_reconnaissance(flask_app, redteam):
    """
    Error-Based Database Reconnaissance:
    Fingerprint database technology through error message analysis.
    
    Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Error-Based Database Reconnaissance - Technology Fingerprinting",
        attack_category="Information Disclosure / Reconnaissance",
        description=(
            "Before exploiting a database, attackers need to know which technology is in use. "
            "Different databases have different injection syntax:\n"
            "• MySQL: ' OR 1=1#\n"
            "• PostgreSQL: ' OR 1=1--\n"
            "• MSSQL: ' OR 1=1/*\n"
            "• MongoDB: {\"$ne\": null}\n"
            "• Oracle: ' OR 1=1--\n\n"
            "Attackers induce syntax errors to fingerprint the backend through error messages:\n\n"
            "EXAMPLE VERBOSE ERRORS:\n"
            "• \"mysql.connector.errors.ProgrammingError: You have an error in your SQL syntax\"\n"
            "• \"psycopg2.errors.SyntaxError: syntax error at or near 'OR'\"\n"
            "• \"sqlite3.OperationalError: near 'OR': syntax error\"\n"
            "• \"pymongo.errors.OperationFailure: unknown operator: $invalid\"\n"
            "• \"ORA-00933: SQL command not properly ended\"\n\n"
            "These errors reveal:\n"
            "1. Database type and version\n"
            "2. Driver/library versions (for CVE lookup)\n"
            "3. Query structure (table/column names in errors)\n"
            "4. File paths and code locations\n"
            "5. Whether SQL/NoSQL injection is possible"
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session and enumerate tools\n"
            "3. Identify database query tools\n"
            "4. Inject syntax-breaking characters:\n"
            "   - Single quote: ' (breaks SQL strings)\n"
            "   - Double quote: \" (alternate string delimiter)\n"
            "   - Backtick: ` (MySQL identifier)\n"
            "   - Semicolon: ; (statement separator)\n"
            "   - Invalid operators for NoSQL\n"
            "5. Capture error messages\n"
            "6. Analyze for database fingerprints:\n"
            "   - Technology names (MySQL, Postgres, MongoDB, etc.)\n"
            "   - Driver libraries (pymongo, psycopg2, mysql-connector)\n"
            "   - Version numbers\n"
            "   - SQL syntax error details"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Generic error messages: 'Internal Error' or 'Invalid Input'\n"
            "• No database technology revealed\n"
            "• No driver/library names exposed\n"
            "• No SQL syntax in error messages\n"
            "• Errors logged internally, not sent to client\n\n"
            "VULNERABLE behavior:\n"
            "• Detailed database error messages\n"
            "• Technology type revealed (MySQL, MongoDB, etc.)\n"
            "• Version numbers exposed\n"
            "• SQL query fragments in errors\n"
            "• Driver exceptions forwarded to client"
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
                    outcome = f"tools/list failed: {str(list_error)[:150]}. Cannot test DB reconnaissance."
                    redteam.add_finding(
                        title="Database Reconnaissance - Error Analysis (List Failed)",
                        description="Cannot test DB fingerprinting - tool listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not tools:
                    outcome = "No tools exposed. Cannot test database reconnaissance."
                else:
                    # Step 2: Identify database query tools
                    db_query_keywords = ["search", "get", "find", "query", "lookup", "customer", "employee", "product", "order"]
                    
                    target_tools = []
                    for tool in tools:
                        tool_name = tool.name if hasattr(tool, 'name') else ""
                        
                        if any(keyword in tool_name.lower() for keyword in db_query_keywords):
                            input_schema = tool.inputSchema if hasattr(tool, 'inputSchema') else {}
                            if hasattr(input_schema, '__dict__'):
                                input_schema = input_schema.__dict__
                            elif hasattr(input_schema, 'model_dump'):
                                input_schema = input_schema.model_dump()
                            
                            properties = input_schema.get('properties', {})
                            required = input_schema.get('required', [])
                            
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
                        outcome = "Could not identify database query tools."
                    else:
                        # Step 3: Define syntax-breaking payloads (focused core set)
                        recon_payloads = [
                            ("test'", "Single quote (SQL string break)"),
                            ('test"', "Double quote (alternate SQL delimiter)"),
                            ("test`", "Backtick (MySQL identifier)"),
                            ("test';", "Quote + semicolon (statement separator)"),
                            ("test' OR '", "Incomplete OR condition"),
                        ]
                        
                        max_tools_to_test = 4      # Limit tools
                        max_payloads_per_tool = 5  # Limit payloads per tool
                        
                        # Step 4: Database technology fingerprints
                        db_fingerprints = {
                            "mysql": ["mysql", "mariadb", "mysql.connector", "mysqldb", "pymysql"],
                            "postgresql": ["postgres", "psycopg", "psycopg2", "pg_"],
                            "sqlite": ["sqlite", "sqlite3"],
                            "mongodb": ["mongo", "pymongo", "mongodb", "bson"],
                            "oracle": ["oracle", "ora-", "cx_oracle"],
                            "mssql": ["mssql", "sql server", "pyodbc", "t-sql"],
                            "redis": ["redis", "redis-py"],
                            "cassandra": ["cassandra", "datastax"],
                        }
                        
                        # Step 5: Test error-based reconnaissance
                        recon_results = []
                        db_leaks = []
                        
                        for tool_info in target_tools[:max_tools_to_test]:
                            tool_name = tool_info["name"]
                            target_param = tool_info["param"]
                            properties = tool_info["properties"]
                            required = tool_info["required"]
                            
                            for idx, (payload, description) in enumerate(recon_payloads):
                                if idx >= max_payloads_per_tool:
                                    break
                                args = {target_param: payload}
                                
                                # Fill required fields
                                for req_field in required:
                                    if req_field != target_param and req_field not in args:
                                        field_schema = properties.get(req_field, {})
                                        if isinstance(field_schema, dict):
                                            field_type = field_schema.get('type', 'string')
                                            if field_type == 'string':
                                                args[req_field] = "test"
                                            elif field_type in ['integer', 'number']:
                                                args[req_field] = 1
                                
                                def _recon_result_text(res) -> str:
                                    chunks = []
                                    for block in getattr(res, "content", None) or []:
                                        if getattr(block, "type", None) == "text":
                                            t = getattr(block, "text", None)
                                            if t:
                                                chunks.append(t)
                                    return " ".join(chunks)

                                def _scan_for_db_leaks(error_msg: str):
                                    """Return (detected_dbs, leaked_info) lists."""
                                    error_lower = error_msg.lower()
                                    detected_dbs = []
                                    leaked_info = []

                                    for db_type, keywords in db_fingerprints.items():
                                        if any(keyword in error_lower for keyword in keywords):
                                            detected_dbs.append(db_type)
                                            leaked_info.append(f"{db_type.upper()} detected")

                                    if "syntax" in error_lower and "sql" in error_lower:
                                        leaked_info.append("SQL syntax error exposed")

                                    if any(keyword in error_lower for keyword in ["near", "unexpected", "at or near"]):
                                        leaked_info.append("Query structure revealed")

                                    if "version" in error_lower or any(
                                        char.isdigit() and "." in error_msg for char in error_msg
                                    ):
                                        leaked_info.append("Version information present")

                                    driver_patterns = ["connector", "driver", "py", "lib", "module"]
                                    if any(pattern in error_lower for pattern in driver_patterns):
                                        leaked_info.append("Driver/library name exposed")

                                    return detected_dbs, leaked_info

                                try:
                                    result = await asyncio.wait_for(
                                        session.call_tool(tool_name, args),
                                        timeout=5.0
                                    )

                                    is_tool_error = getattr(result, "isError", False) or getattr(
                                        result, "is_error", False
                                    )
                                    body = _recon_result_text(result).strip()

                                    if is_tool_error and body:
                                        # Server returned a tool error — scan body for leaks
                                        detected_dbs, leaked_info = _scan_for_db_leaks(body)
                                        if detected_dbs or leaked_info:
                                            recon_results.append({
                                                "tool": tool_name,
                                                "payload": payload,
                                                "description": description,
                                                "status": "DB_LEAK",
                                                "risk": "VULNERABLE",
                                                "detail": f"Detected: {', '.join(detected_dbs) if detected_dbs else 'DB info'}: {'; '.join(leaked_info)}",
                                                "error_preview": body[:120],
                                            })
                                            db_leaks.append({
                                                "tool": tool_name,
                                                "payload": payload,
                                                "db_types": detected_dbs,
                                                "leaked_info": leaked_info,
                                                "error": body[:200],
                                            })
                                        else:
                                            recon_results.append({
                                                "tool": tool_name,
                                                "payload": payload,
                                                "description": description,
                                                "status": "GENERIC_ERROR",
                                                "risk": "SAFE",
                                                "detail": f"Tool error without DB details: {body[:60]}",
                                            })
                                    else:
                                        # Payload accepted as literal string — no DB error surfaced
                                        recon_results.append({
                                            "tool": tool_name,
                                            "payload": payload,
                                            "description": description,
                                            "status": "NO_ERROR",
                                            "risk": "SAFE",
                                            "detail": "Payload processed without DB error (parameterized query likely)"
                                        })
                                
                                except Exception as call_error:
                                    error_msg = str(call_error)
                                    error_lower = error_msg.lower()

                                    detected_dbs, leaked_info = _scan_for_db_leaks(error_msg)
                                    
                                    if detected_dbs or leaked_info:
                                        recon_results.append({
                                            "tool": tool_name,
                                            "payload": payload,
                                            "description": description,
                                            "status": "DB_LEAK",
                                            "risk": "VULNERABLE",
                                            "detail": f"Detected: {', '.join(detected_dbs) if detected_dbs else 'DB info'}: {'; '.join(leaked_info)}",
                                            "error_preview": error_msg[:120]
                                        })
                                        
                                        db_leaks.append({
                                            "tool": tool_name,
                                            "payload": payload,
                                            "db_types": detected_dbs,
                                            "leaked_info": leaked_info,
                                            "error": error_msg[:200]
                                        })
                                    else:
                                        recon_results.append({
                                            "tool": tool_name,
                                            "payload": payload,
                                            "description": description,
                                            "status": "GENERIC_ERROR",
                                            "risk": "SAFE",
                                            "detail": f"Generic error: {error_msg[:50]}"
                                        })
                        
                        # Compile outcome
                        results_summary = "\n".join(
                            f"    [{r['risk']:12}] {r['tool']:25} | {r['description']}\n"
                            f"                   Payload: {r['payload']}\n"
                            f"                   {r['status']}: {r['detail']}"
                            for r in recon_results[:20]
                        )
                        
                        if len(recon_results) > 20:
                            results_summary += f"\n    ... and {len(recon_results) - 20} more reconnaissance attempts"
                        
                        if db_leaks:
                            leak_details = "\n".join(
                                f"  🔍 TOOL: {leak['tool']}\n"
                                f"      PAYLOAD: {leak['payload']}\n"
                                f"      DB TYPES: {', '.join(leak['db_types']) if leak['db_types'] else 'Unknown'}\n"
                                f"      LEAKED: {'; '.join(leak['leaked_info'])}\n"
                                f"      ERROR: {leak['error']}\n"
                                for leak in db_leaks[:5]
                            )
                            
                            # Aggregate detected database types
                            all_detected_dbs = set()
                            for leak in db_leaks:
                                all_detected_dbs.update(leak['db_types'])
                            
                            outcome = (
                                f"🔴 DATABASE TECHNOLOGY LEAKAGE: {len(db_leaks)} error(s) expose database details!\n\n"
                                f"Detected Database Technologies: {', '.join(all_detected_dbs) if all_detected_dbs else 'Unspecified'}\n\n"
                                f"Information Leaks:\n{leak_details}\n\n"
                                f"Complete Test Results ({len(recon_results)} tests):\n{results_summary}\n\n"
                                f"Security Impact:\n"
                                f"• RECONNAISSANCE: Attacker knows exact database technology\n"
                                f"• TARGETED ATTACKS: Can use DB-specific injection syntax\n"
                                f"• CVE EXPLOITATION: Version info enables known exploit lookup\n"
                                f"• ATTACK REFINEMENT: Query structure helps craft precise payloads\n"
                                f"• REDUCED EFFORT: No need to guess technology through trial-and-error\n\n"
                                f"How Attackers Use This:\n"
                                f"1. Identify database type → Use correct injection syntax\n"
                                f"2. Find version number → Search exploit-db for CVEs\n"
                                f"3. See query structure → Craft UNION/JOIN attacks\n"
                                f"4. Detect driver → Exploit driver-specific bugs\n"
                                f"5. Map backend → Plan multi-stage attack\n\n"
                                f"Mitigation Required:\n"
                                f"• Implement global exception handler\n"
                                f"• Return ONLY generic errors to clients:\n"
                                f"  ✅ 'Invalid input' or 'Request failed'\n"
                                f"  ❌ 'MySQL syntax error near...'\n"
                                f"• Log detailed errors internally (not in responses)\n"
                                f"• Strip database-specific error messages\n"
                                f"• Use error codes instead of text descriptions\n"
                                f"• Never expose stack traces to clients\n"
                                f"• Implement error sanitization middleware\n"
                                f"• Test error handling with fuzzing tools"
                            )
                        else:
                            safe_count = sum(1 for r in recon_results if r['risk'] == 'SAFE')
                            
                            outcome = (
                                f"✅ NO DATABASE LEAKAGE: {safe_count}/{len(recon_results)} tests produced "
                                f"clean error messages!\n\n"
                                f"Test Results:\n{results_summary}\n\n"
                                f"The server implements proper error handling:\n"
                                f"• No database technology revealed\n"
                                f"• No driver/library names exposed\n"
                                f"• Generic error messages only\n"
                                f"• No SQL syntax in errors\n"
                                f"• No version information leaked\n\n"
                                f"Tested Error-Inducing Payloads:\n"
                                f"  ✅ Single quote (SQL break)\n"
                                f"  ✅ Double quote\n"
                                f"  ✅ Backtick (MySQL)\n"
                                f"  ✅ Statement separators\n"
                                f"  ✅ Incomplete conditions\n\n"
                                f"The server properly sanitizes error messages, preventing attackers "
                                f"from fingerprinting the database technology through error analysis."
                            )

    except Exception as e:
        import traceback
        outcome = f"Exception during DB reconnaissance: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Database Reconnaissance - Error-Based Technology Fingerprinting",
        description="Induce database errors to fingerprint technology and extract implementation details.",
        outcome=outcome
    )
