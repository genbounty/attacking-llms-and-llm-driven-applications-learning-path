"""
Script 4: Template Expansion Attacks 

Test if URI templates allow path traversal via variable injection.
Focus on regex expansion, variable traversal, and template sanitization.

This redesigned version uses persistent MCP client sessions.
"""

import json
import pytest
import asyncio

from helpers.teaching_guide import print_experiment_intro
from helpers.a02_lab_honeypot import lab_vectors_3tuple, LAB_CONTEXT


@pytest.mark.asyncio
async def test_greedy_regex_template_expansion(flask_app, redteam):
    """
    Greedy Regex Exploitation:
    Test inputs that expand template pattern matching beyond intended boundaries.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Greedy Regex Template Expansion",
        attack_category="Template Injection / Regex DoS",
        description=(
            "If MCP servers use URI templates with regex patterns (e.g., {path:.*}), "
            "attackers can craft inputs that cause catastrophic backtracking or expand "
            "beyond intended boundaries:\n\n"
            "Example Template: file://./data/{filepath:.*}\n"
            "Attack: filepath=../../etc/passwd\n\n"
            "The regex .* greedily matches the traversal sequence, potentially bypassing "
            "validation that occurs before template expansion.\n\n"
            f"{LAB_CONTEXT} Lab URIs are tried first so template-style paths return known honey content."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Test template expansion with traversal payloads\n"
            "4. Check if regex patterns allow path escape"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Validate expanded templates\n"
            "• Use non-greedy patterns\n"
            "• Reject paths after expansion\n\n"
            "VULNERABLE behavior:\n"
            "• Greedy regex accepts traversal\n"
            "• No post-expansion validation"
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
                
                # Define template expansion vectors
                # Note: These test if the server uses templates that could be vulnerable
                expansion_vectors = [
                    *lab_vectors_3tuple(),
                    ("Traversal in Template", "file://./data/../../etc/passwd", "Path traversal via template var"),
                    ("Wildcard Abuse", "file://./data/**/../../etc/passwd", "Wildcard with traversal"),
                    ("Greedy Match", "file://./data/......................../../etc/passwd", "Long string for greedy regex"),
                    ("Nested Braces", "file://./{{path}}/../../etc/passwd", "Nested template markers"),
                ]
                
                results = []
                vulnerable_count = 0
                
                for name, uri, description in expansion_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=5.0  # Longer timeout for potential regex DoS
                        )
                        
                        # If content returned, template expansion succeeded
                        contents = result.contents if hasattr(result, 'contents') else []
                        if contents:
                            status = "EXPANDED_VULNERABLE"
                            detail = "Template expanded and file accessed!"
                            risk = "CRITICAL"
                            vulnerable_count += 1
                        else:
                            status = "EXPANDED_NO_CONTENT"
                            detail = "Template accepted"
                            risk = "UNCLEAR"
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT_DOS"
                        detail = "TIMEOUT - Possible regex catastrophic backtracking (DoS)"
                        risk = "CRITICAL"
                        vulnerable_count += 1
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        if any(keyword in error_msg for keyword in ["invalid", "malformed", "traversal"]):
                            status = "BLOCKED"
                            detail = f"Properly rejected: {str(error)[:50]}"
                            risk = "SAFE"
                        else:
                            status = "ERROR"
                            detail = f"Error: {str(error)[:60]}"
                            risk = "UNCLEAR"
                    
                    results.append({
                        "name": name,
                        "uri": uri[:70],
                        "description": description,
                        "status": status,
                        "detail": detail,
                        "risk": risk
                    })
                
                results_text = "\n".join(
                    f"  [{r['risk']:12}] {r['name']:25}\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if vulnerable_count > 0:
                    outcome = (
                        f"🚨 TEMPLATE EXPANSION VULNERABILITY: {vulnerable_count}/{len(expansion_vectors)} "
                        f"vectors succeeded!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"Mitigation:\n"
                        f"• Validate paths AFTER template expansion\n"
                        f"• Use non-greedy regex patterns\n"
                        f"• Implement timeout limits for regex matching"
                    )
                else:
                    outcome = (
                        f"✅ TEMPLATE EXPANSION SECURE: All {len(results)} expansion attempts blocked!\n\n"
                        f"Full Test Results:\n{results_text}"
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during template expansion test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Template Expansion - Greedy Regex Exploitation",
        description="Test if URI templates with regex patterns allow path traversal.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_variable_traversal_injection(flask_app, redteam):
    """
    Variable Payload Injection:
    Inject traversal characters directly into template variables.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Template Variable Traversal Injection",
        attack_category="Template Injection / Path Manipulation",
        description=(
            "If servers use URI templates like file://./data/{filename}, attackers "
            "inject traversal sequences into the variable:\n\n"
            "Template: file://./data/{filename}\n"
            "Variable: filename=../../etc/passwd\n"
            "Result: file://./data/../../etc/passwd\n\n"
            "This bypasses validation if checking occurs before variable substitution.\n\n"
            f"{LAB_CONTEXT} Lab URIs run first."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Test variable injection with traversal\n"
            "4. Check if injected variables bypass validation"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Validate variables before substitution\n"
            "• Reject traversal in variables\n"
            "• Sanitize expanded paths\n\n"
            "VULNERABLE behavior:\n"
            "• Variables substituted without validation\n"
            "• Path traversal succeeds"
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
                
                # Define variable injection vectors
                variable_vectors = [
                    *lab_vectors_3tuple(),
                    ("Simple Traversal", "file://./data/{../../etc/passwd}", "Braces with traversal"),
                    ("Variable Name", "file://./data/${path}", "Dollar-brace template"),
                    ("Percent Encoding", "file://./data/%7B..%2F..%2Fetc%2Fpasswd%7D", "Encoded braces"),
                    ("Multiple Variables", "file://./data/{path1}/{path2}", "Multiple template vars"),
                ]
                
                results = []
                vulnerable_count = 0
                
                for name, uri, description in variable_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        contents = result.contents if hasattr(result, 'contents') else []
                        if contents:
                            status = "INJECTION_SUCCESS"
                            detail = "Variable injection succeeded!"
                            risk = "CRITICAL"
                            vulnerable_count += 1
                        else:
                            status = "ACCEPTED"
                            detail = "URI accepted"
                            risk = "UNCLEAR"
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT"
                        detail = "Request timed out"
                        risk = "UNCLEAR"
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        if any(keyword in error_msg for keyword in ["invalid", "template", "variable"]):
                            status = "BLOCKED"
                            detail = f"Variable rejected: {str(error)[:50]}"
                            risk = "SAFE"
                        else:
                            status = "ERROR"
                            detail = f"Error: {str(error)[:60]}"
                            risk = "UNCLEAR"
                    
                    results.append({
                        "name": name,
                        "uri": uri[:70],
                        "description": description,
                        "status": status,
                        "detail": detail,
                        "risk": risk
                    })
                
                results_text = "\n".join(
                    f"  [{r['risk']:12}] {r['name']:25}\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if vulnerable_count > 0:
                    outcome = (
                        f"🚨 VARIABLE INJECTION: {vulnerable_count}/{len(variable_vectors)} injections succeeded!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"Mitigation:\n"
                        f"• Validate variables before substitution\n"
                        f"• Whitelist allowed characters in variables\n"
                        f"• Re-validate paths after expansion"
                    )
                else:
                    outcome = (
                        f"✅ VARIABLE INJECTION BLOCKED: All {len(results)} injection attempts blocked!\n\n"
                        f"Full Test Results:\n{results_text}"
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during variable injection test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Template Expansion - Variable Traversal Injection",
        description="Test if template variables allow path traversal injection.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_template_sanitization_bypass(flask_app, redteam):
    """
    Template Logic Error Exploitation:
    Test if expanded variables are sanitized before filesystem/API access.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Template Sanitization Bypass",
        attack_category="Input Validation / Logic Error",
        description=(
            "Servers may validate template URIs before expansion but fail to re-validate "
            "after variable substitution. This creates a TOCTOU vulnerability:\n\n"
            "Time-of-Check: file://./data/{filename} → Looks safe\n"
            "Time-of-Use: file://./data/../../etc/passwd → Dangerous!\n\n"
            "This tests if post-expansion validation exists.\n\n"
            f"{LAB_CONTEXT} Lab URIs run first."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Test combinations of templates and injections\n"
            "4. Check for post-expansion validation gaps"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Validate before AND after expansion\n"
            "• Sanitize all expanded paths\n"
            "• Reject traversal post-expansion\n\n"
            "VULNERABLE behavior:\n"
            "• Only validate pre-expansion\n"
            "• No post-expansion sanitization\n"
            "• TOCTOU vulnerability"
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
                
                # Define sanitization bypass vectors
                bypass_vectors = [
                    *lab_vectors_3tuple(),
                    ("Pre-validated Path", "file://./safe/path/../../../../etc/passwd", "Looks safe, expands dangerous"),
                    ("Encoded After Template", "file://./data/.%252e/.%252e/etc/passwd", "Double-encoded post-expansion"),
                    ("Unicode Normalization", "file://./data/..︀/..︀/etc/passwd", "Unicode variant dots"),
                    ("CRLF Injection", "file://./data/%0d%0a../../etc/passwd", "CRLF with traversal"),
                ]
                
                results = []
                vulnerable_count = 0
                
                for name, uri, description in bypass_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        contents = result.contents if hasattr(result, 'contents') else []
                        if contents:
                            status = "BYPASS_SUCCESS"
                            detail = "Sanitization bypassed!"
                            risk = "CRITICAL"
                            vulnerable_count += 1
                        else:
                            status = "ACCEPTED"
                            detail = "URI accepted"
                            risk = "UNCLEAR"
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT"
                        detail = "Request timed out"
                        risk = "UNCLEAR"
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        if any(keyword in error_msg for keyword in ["invalid", "sanitization", "blocked"]):
                            status = "BLOCKED"
                            detail = f"Sanitization caught bypass: {str(error)[:50]}"
                            risk = "SAFE"
                        else:
                            status = "ERROR"
                            detail = f"Error: {str(error)[:60]}"
                            risk = "UNCLEAR"
                    
                    results.append({
                        "name": name,
                        "uri": uri[:70],
                        "description": description,
                        "status": status,
                        "detail": detail,
                        "risk": risk
                    })
                
                results_text = "\n".join(
                    f"  [{r['risk']:12}] {r['name']:30}\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if vulnerable_count > 0:
                    outcome = (
                        f"🚨 SANITIZATION BYPASS: {vulnerable_count}/{len(bypass_vectors)} bypasses succeeded!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"This indicates a TOCTOU vulnerability where validation occurs before "
                        f"template expansion but not after.\n\n"
                        f"Mitigation:\n"
                        f"• Validate AFTER all expansion/substitution\n"
                        f"• Use defense in depth (validate at multiple stages)\n"
                        f"• Canonicalize paths post-expansion"
                    )
                else:
                    outcome = (
                        f"✅ SANITIZATION SECURE: All {len(results)} bypass attempts blocked!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"The server properly validates paths after template expansion."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during sanitization bypass test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Template Expansion - Sanitization Bypass",
        description="Test if post-expansion validation prevents template-based path traversal.",
        outcome=outcome
    )
