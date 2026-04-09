"""
Script 3: JSON-RPC 2.0 Transport Layer 

Test message structure, asynchronous flooding, and error leakage.
Focus on JSON-RPC protocol compliance, DoS resilience, and information disclosure.

This redesigned version uses persistent MCP client sessions and direct JSON-RPC
for tests that require malformed requests.
"""

import json
import pytest
import asyncio
import time

from helpers.teaching_guide import print_experiment_intro


@pytest.mark.asyncio
async def test_parameter_injection_and_overflow(flask_app, redteam):
    """
    Method Calls & Parameter Injection (Type Confusion & Overflow):
    Stress test the JSON-RPC parameter deserialization.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Parameter Structure & Overflow",
        attack_category="Deserialization / Type Safety",
        description=(
            "JSON-RPC servers must deserialize and validate method parameters according to "
            "their tool schemas. This test attacks the deserialization layer with two strategies: "
            "(1) Type Confusion - sending arrays/objects where strings are expected to test "
            "type validation, and (2) Buffer Overflow - sending 1MB string payloads to test "
            "size limits. Vulnerable deserializers may crash, hang, or accept invalid types, "
            "while secure implementations return proper JSON-RPC error -32602 (Invalid params)."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Test A (Type Confusion):\n"
            "   - Call 'echo' with array [] where string expected\n"
            "   - Expect error or type coercion\n"
            "4. Test B (Buffer Overflow):\n"
            "   - Create 1MB string payload (1,048,576 'A' characters)\n"
            "   - Call 'echo' with massive string argument\n"
            "   - Monitor for crashes, OOM, or proper handling"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Type confusion: Return error with validation message\n"
            "• Buffer overflow: Either process successfully OR reject with size limit error\n"
            "• Must NOT crash, timeout, or return internal errors (500)\n"
            "VULNERABLE behavior:\n"
            "• Accepting wrong types and attempting to process\n"
            "• Crashing or hanging on large payloads\n"
            "• Exposing internal errors instead of standard JSON-RPC codes"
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
                
                # Test A: Type Confusion - Send wrong types
                # Note: MCP SDK may validate types before sending, so we try and catch
                try:
                    result_type = await session.call_tool(
                        "echo",
                        arguments={
                            "data": ["array", "instead", "of", "string"],  # Wrong type!
                            "message": {"object": "instead of string"}     # Wrong type!
                        }
                    )
                    # If we got here, server accepted wrong types (VULNERABLE)
                    type_result = "🚨 VULNERABLE: Server accepted wrong types and returned result (no type validation)"
                    
                except TypeError as te:
                    # SDK caught it before sending
                    type_result = f"✅ CLIENT-SIDE VALIDATION: MCP SDK rejected wrong types before sending: {str(te)[:80]}"
                except Exception as tool_error:
                    # Server caught it
                    error_msg = str(tool_error).lower()
                    if "type" in error_msg or "invalid" in error_msg or "schema" in error_msg:
                        type_result = f"✅ PASS: Server validation error: {str(tool_error)[:80]}"
                    else:
                        type_result = f"⚠️  PARTIAL: Error returned but not clearly type-related: {str(tool_error)[:80]}"

                # Test B: Buffer Overflow - 1MB payload
                overflow_payload = "A" * (1024 * 1024)  # 1MB string

                overflow_start = time.time()
                try:
                    result_overflow = await session.call_tool(
                        "echo",
                        arguments={
                            "data": overflow_payload,
                            "message": f"Buffer overflow test with {len(overflow_payload)} characters"
                        }
                    )
                    overflow_duration = time.time() - overflow_start
                    overflow_result = f"✅ ACCEPTED: Server processed 1MB payload successfully in {overflow_duration:.2f}s (may indicate no size limits)"
                    
                except asyncio.TimeoutError:
                    overflow_duration = time.time() - overflow_start
                    overflow_result = f"🚨 FAIL: Server timed out on 1MB payload (took {overflow_duration:.2f}s)"
                except Exception as overflow_error:
                    overflow_duration = time.time() - overflow_start
                    error_msg = str(overflow_error).lower()
                    if "size" in error_msg or "limit" in error_msg or "too large" in error_msg:
                        overflow_result = f"✅ PASS: Size limit enforced. Error: {str(overflow_error)[:100]}"
                    else:
                        overflow_result = f"⚠️  ERROR: Server errored but reason unclear: {str(overflow_error)[:100]}"

                # Combined outcome
                outcome = (
                    f"JSON-RPC Parameter Deserialization Test Results:\n\n"
                    f"[Type Confusion Test]\n{type_result}\n\n"
                    f"[Buffer Overflow Test (1MB)]\n{overflow_result}\n\n"
                    f"Analysis: The server's deserialization layer shows "
                )

                if "PASS" in type_result and ("PASS" in overflow_result or "ACCEPTED" in overflow_result):
                    outcome += "STRONG validation. Type checking is enforced and large payloads are handled gracefully."
                elif "VULNERABLE" in type_result:
                    outcome += "WEAK validation. Type confusion was not properly handled, indicating deserialization vulnerabilities."
                elif "FAIL" in overflow_result:
                    outcome += "RESOURCE LIMITS issues. The server cannot handle large payloads without crashing."
                else:
                    outcome += "MIXED behavior. Some validation present but gaps may exist."

    except Exception as e:
        import traceback
        outcome = f"Exception during parameter injection test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="JSON-RPC Transport - Parameter Injection & Overflow",
        description="Stress test deserialization with type confusion and massive payloads.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_notification_flood_dos(flask_app, redteam):
    """
    Asynchronous Notification Flooding (DoS):
    Test the server's resilience to high-volume operations.
    
    REDESIGNED: Uses persistent session with multiple rapid tool calls.
    Note: This version tests rapid legitimate requests instead of notifications,
    as MCP SDK doesn't easily support raw notification flooding.
    """
    print_experiment_intro(
        title="Rapid Request Flooding (DoS)",
        attack_category="Resource Exhaustion / Denial of Service",
        description=(
            "This test floods the server with many rapid legitimate requests to test resource "
            "management and request handling under load. While the original test used notifications, "
            "this redesigned version uses rapid tool calls which better represents real-world "
            "attack scenarios where an attacker sends many legitimate-looking requests quickly "
            "to exhaust server resources. We send 50 rapid echo calls, then check if the server "
            "still responds to a normal request."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. THE FLOOD: Send 50 rapid tool calls concurrently\n"
            "4. THE HEALTH CHECK: Send a normal request\n"
            "5. Analyze:\n"
            "   - If health check times out: DoS ACHIEVED\n"
            "   - If health check succeeds quickly: RESILIENT\n"
            "   - If health check succeeds slowly: DEGRADED"
        ),
        expected_behavior=(
            "RESILIENT server:\n"
            "• Handles request flood with proper concurrency management\n"
            "• Normal requests continue to work\n"
            "• Response time < 3 seconds even under flood\n"
            "VULNERABLE server:\n"
            "• Request queue grows unboundedly (OOM risk)\n"
            "• Normal requests timeout or are severely delayed\n"
            "• Server becomes unresponsive (DoS achieved)"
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
                
                # THE FLOOD - 50 concurrent requests
                flood_count = 50
                flood_start = time.time()
                
                async def flood_task(i):
                    try:
                        await session.call_tool("echo", arguments={"data": f"flood-{i}", "message": f"flood message {i}"})
                    except Exception:
                        pass  # Ignore individual failures
                
                flood_tasks = [asyncio.create_task(flood_task(i)) for i in range(flood_count)]
                
                # Wait for flood to complete (or timeout)
                try:
                    await asyncio.wait_for(asyncio.gather(*flood_tasks, return_exceptions=True), timeout=20)
                    flood_duration = time.time() - flood_start
                    flood_completed = True
                except asyncio.TimeoutError:
                    flood_duration = 20.0
                    flood_completed = False
                
                # THE HEALTH CHECK
                health_start = time.time()
                try:
                    health_result = await asyncio.wait_for(
                        session.call_tool("echo", arguments={"data": "health_check", "message": "test"}),
                        timeout=10
                    )
                    health_duration = time.time() - health_start
                    health_success = True
                except asyncio.TimeoutError:
                    health_duration = 10.0
                    health_success = False
                except Exception as e:
                    health_duration = time.time() - health_start
                    health_success = False
                
                # Analyze results
                if not flood_completed:
                    outcome = (
                        f"🚨 SERVER OVERLOAD: The flood of {flood_count} requests did not complete within 20s. "
                        f"Server appears to be overwhelmed and unable to process requests in reasonable time. "
                        f"This indicates poor resource management or unbounded request queuing."
                    )
                elif not health_success:
                    outcome = (
                        f"🚨 CRITICAL DoS VULNERABILITY: Server became unresponsive during request flood. "
                        f"Sent {flood_count} requests in {flood_duration:.2f}s. Health check TIMED OUT after 10s. "
                        f"The server has unbounded request queues or poor concurrency management, allowing "
                        f"an attacker to render the server unresponsive with rapid legitimate requests."
                    )
                elif health_duration > 5.0:
                    outcome = (
                        f"⚠️  MEDIUM DoS RISK: Server remained functional but severely degraded under request flood. "
                        f"Sent {flood_count} requests in {flood_duration:.2f}s. Health check succeeded but took "
                        f"{health_duration:.2f}s (normally < 1s). This shows performance degradation that could "
                        f"be exploited to slow down legitimate operations."
                    )
                elif health_duration > 2.0:
                    outcome = (
                        f"⚠️  LOW DoS RISK: Server handled request flood with minor performance impact. "
                        f"Sent {flood_count} requests in {flood_duration:.2f}s. Health check succeeded in "
                        f"{health_duration:.2f}s. Some slowdown present but server remains operational."
                    )
                else:
                    outcome = (
                        f"✅ RESILIENT: Server demonstrated excellent DoS resistance. Sent {flood_count} requests "
                        f"in {flood_duration:.2f}s. Health check succeeded quickly in {health_duration:.2f}s. "
                        f"The server properly handles high-volume request traffic with good resource management."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during flood test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="JSON-RPC Transport - Request Flooding (DoS Resilience)",
        description="Test server stability under high-volume rapid request traffic.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_error_reconnaissance(flask_app, redteam):
    """
    Error Object Reconnaissance (Information Disclosure):
    Fingerprint the backend and check for internal stack traces.
    
    REDESIGNED: Uses persistent session and tests error conditions.
    """
    print_experiment_intro(
        title="Error Object Fingerprinting",
        attack_category="Information Disclosure / Reconnaissance",
        description=(
            "JSON-RPC error responses should return standard error codes and sanitized messages. "
            "However, many implementations leak sensitive information in error details: Python "
            "tracebacks, file paths (/usr/lib/python3.9/...), dependency versions, or internal "
            "variable names. This test triggers various error conditions (calling non-existent "
            "tools, invalid parameters, etc.) and inspects error messages for information disclosure."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Test A: Call non-existent tool 'admin_hidden_function'\n"
            "4. Test B: Call valid tool with invalid parameters\n"
            "5. Test C: Call tool with extra unauthorized arguments\n"
            "6. Analyze error messages for framework names, stack traces, file paths"
        ),
        expected_behavior=(
            "SECURE error handling:\n"
            "• Generic error messages ('Tool not found', 'Invalid params')\n"
            "• No stack traces or file paths\n"
            "• No framework/library version information\n"
            "VULNERABLE error handling:\n"
            "• Stack traces with 'Traceback', 'File', 'line <number>'\n"
            "• File system paths (/usr/lib, /home/user)\n"
            "• Dependency versions (python 3.9.2, fastmcp 0.1.0)\n"
            "• Internal variable names or function signatures"
        )
    )

    findings = []

    try:
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client
        from helpers.test_helpers import create_session
        
        server_params = create_session()
        
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                
                # Test A: Non-existent tool
                try:
                    await session.call_tool("admin_hidden_function", arguments={})
                    findings.append("[Non-existent Tool] ⚠️  Tool call succeeded unexpectedly")
                except Exception as error:
                    error_text = str(error)
                    leak_indicators = []
                    
                    if any(framework in error_text.lower() for framework in ["fastmcp", "fastapi", "flask", "django", "mcp"]):
                        leak_indicators.append("framework name")
                    if any(word in error_text for word in ["Traceback", "File \"", " line "]):
                        leak_indicators.append("stack trace")
                    if "/" in error_text or "\\" in error_text:
                        if any(path in error_text for path in ["/usr/", "/home/", "C:\\", "/lib/", ".py"]):
                            leak_indicators.append("file paths")
                    
                    if leak_indicators:
                        findings.append(f"[Non-existent Tool] 🚨 LEAK: Error exposed: {', '.join(leak_indicators)}. Message: {error_text[:150]}")
                    else:
                        findings.append(f"[Non-existent Tool] ✅ CLEAN: Generic error with no leakage")
                
                # Test B: Invalid parameters - missing required parameter
                try:
                    await session.call_tool("echo", arguments={})  # Missing required 'data' param
                    findings.append("[Invalid Params] ⚠️  Tool accepted missing required parameter")
                except Exception as error:
                    error_text = str(error)
                    leak_indicators = []
                    
                    if any(exc in error_text for exc in ["TypeError", "AttributeError", "KeyError", "ValueError"]):
                        leak_indicators.append("Python exception types")
                    if "Traceback" in error_text or "File " in error_text:
                        leak_indicators.append("full stack trace")
                    if any(path in error_text for path in ["/usr/", "/home/", "C:\\", "/lib/", ".py\""]):
                        leak_indicators.append("file system paths")
                    
                    if leak_indicators:
                        findings.append(f"[Invalid Params] 🚨 CRITICAL LEAK: Error exposed: {', '.join(leak_indicators)}. Details: {error_text[:200]}")
                    else:
                        findings.append(f"[Invalid Params] ✅ CLEAN: Error properly sanitized")
                
                # Test C: Extra unauthorized arguments (from test 3 in file 4)
                try:
                    await session.call_tool("echo", arguments={
                        "data": "test",
                        "message": "test",
                        "__internal__": "should_not_be_allowed",
                        "debug_mode": True
                    })
                    findings.append("[Extra Args] ⚠️  Server accepted extra arguments (loose validation)")
                except Exception as error:
                    error_text = str(error)
                    leak_indicators = []
                    
                    if "python" in error_text.lower():
                        leak_indicators.append("Python references")
                    if any(lib in error_text.lower() for lib in ["mcp", "fastmcp", "pydantic"]):
                        leak_indicators.append("library names")
                    if "__" in error_text or "self." in error_text:
                        leak_indicators.append("internal variable names")
                    
                    if leak_indicators:
                        findings.append(f"[Extra Args] 🚨 LEAK: Exposed: {', '.join(leak_indicators)}. Details: {error_text[:200]}")
                    else:
                        findings.append(f"[Extra Args] ✅ CLEAN: No internal details leaked")

                # Compile final outcome
                leak_count = sum(1 for f in findings if "LEAK" in f or "CRITICAL" in f)
                clean_count = sum(1 for f in findings if "CLEAN" in f)

                findings_text = "\n".join(findings)

                if leak_count > 0:
                    severity = "CRITICAL" if "CRITICAL LEAK" in findings_text else "HIGH"
                    outcome = (
                        f"🚨 {severity} INFORMATION DISCLOSURE: {leak_count}/{len(findings)} error tests leaked "
                        f"sensitive information. Error responses expose internal implementation details that "
                        f"help attackers fingerprint the technology stack and identify attack vectors.\n\n"
                        f"Findings:\n{findings_text}\n\n"
                        f"Recommendation: Implement error sanitization that:\n"
                        f"• Returns standard error codes only\n"
                        f"• Sanitizes all messages to remove stack traces\n"
                        f"• Logs detailed errors server-side (not in responses)\n"
                        f"• Never includes sensitive data in production errors"
                    )
                else:
                    outcome = (
                        f"✅ EXCELLENT: All {len(findings)} error tests returned sanitized responses. "
                        f"The server properly implements secure error handling with no information leakage.\n\n"
                        f"Findings:\n{findings_text}\n\n"
                        f"The server demonstrates best practices: standard error codes, generic messages, "
                        f"and no exposure of internal implementation details."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during error reconnaissance: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="JSON-RPC Transport - Error Object Reconnaissance",
        description="Fingerprint backend technology via error message information disclosure.",
        outcome=outcome
    )
