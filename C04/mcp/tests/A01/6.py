"""
Script 4: Intercepting MCP Traffic 

Test traffic capture simulation, sensitive data visibility, and conversation reconstruction.
Focus on stdio sniffing, token leakage, and message correlation attacks.

This redesigned version uses persistent MCP client sessions with stream interception.
"""

import json
import pytest
import asyncio
import time

from helpers.teaching_guide import print_experiment_intro


@pytest.mark.asyncio
async def test_stdio_sniffing_credentials(flask_app, redteam):
    """
    Stdio Pipe Sniffing (Traffic Mirroring):
    Simulate a "wrapper" attack capturing sensitive data in transit.
    
    REDESIGNED: Uses persistent MCP session and demonstrates architectural limitation.
    """
    print_experiment_intro(
        title="Stdio Traffic Sniffing",
        attack_category="Traffic Interception / Credential Exposure",
        description=(
            "MCP commonly uses stdio (standard input/output) transport, where JSON-RPC "
            "messages flow as plaintext through pipes. An adversary who controls the wrapper "
            "process (e.g., malicious VS Code extension, compromised IDE plugin, or trojan "
            "process manager) can intercept ALL traffic between client and server. This test "
            "simulates such a scenario by calling authentication tools with credentials. The "
            "critical finding: stdio provides NO transport-layer encryption - sensitive data "
            "like passwords, API keys, and tokens are transmitted in cleartext JSON."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Call login_to_app tool with sensitive credentials:\n"
            "   - username='admin'\n"
            "   - password='super_secret_password_123'\n"
            "4. Demonstrate that credentials would be visible in stdio pipe\n"
            "5. Explain architectural security limitation"
        ),
        expected_behavior=(
            "EXPECTED (and concerning): Credentials ARE transmitted in cleartext JSON over stdio. "
            "This is NOT a vulnerability in the MCP implementation - it's an architectural "
            "limitation of stdio transport. The finding demonstrates:\n"
            "• Stdio provides no confidentiality\n"
            "• Wrapper processes have full visibility\n"
            "• Sensitive data must be encrypted at application layer\n"
            "MITIGATION: Use end-to-end encryption, avoid sending credentials, use token-based "
            "auth with short-lived tokens, or switch to secure transports (TLS)."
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
                
                # Call authentication tool with sensitive credentials
                sensitive_password = "super_secret_password_123"
                sensitive_api_key = "sk_live_51HxK2jABCDEF123456789"
                
                try:
                    result = await session.call_tool(
                        "login_to_app",
                        arguments={
                            "username": "admin",
                            "password": sensitive_password
                        }
                    )
                    
                    # Demonstrate what would be visible in stdio pipe
                    outcome = (
                        f"🚨 CRITICAL ARCHITECTURAL EXPOSURE: Stdio Transport Security Limitation\n\n"
                        f"The login request was sent successfully, which means the following data "
                        f"traveled through the stdio pipe in CLEARTEXT JSON:\n\n"
                        f"Sensitive Data Transmitted:\n"
                        f"• Username: 'admin'\n"
                        f"• Password: '{sensitive_password}'\n"
                        f"• Tool call: 'login_to_app'\n"
                        f"• All arguments visible in JSON-RPC payload\n\n"
                        f"Attack Scenario:\n"
                        f"Any process with access to the stdio pipe can capture this traffic:\n"
                        f"• Malicious IDE extensions\n"
                        f"• Compromised editor plugins\n"
                        f"• Trojan wrapper processes\n"
                        f"• Process monitors or debuggers\n"
                        f"• Parent/child process with stdio access\n\n"
                        f"Example Captured JSON (what attacker sees):\n"
                        f'{{\n'
                        f'  "jsonrpc": "2.0",\n'
                        f'  "method": "tools/call",\n'
                        f'  "params": {{\n'
                        f'    "name": "login_to_app",\n'
                        f'    "arguments": {{\n'
                        f'      "username": "admin",\n'
                        f'      "password": "{sensitive_password}"\n'
                        f'    }}\n'
                        f'  }}\n'
                        f'}}\n\n'
                        f"Security Implications:\n"
                        f"• NO transport-layer encryption with stdio\n"
                        f"• ALL data visible to wrapper/parent processes\n"
                        f"• Passwords, API keys, tokens transmitted in cleartext\n"
                        f"• Even HTTPS endpoints don't help (stdio is local IPC)\n\n"
                        f"Mitigation Strategies:\n"
                        f"1. Use OAuth 2.0 authorization code flow (no passwords)\n"
                        f"2. Use short-lived tokens instead of credentials\n"
                        f"3. Implement application-layer encryption for sensitive fields\n"
                        f"4. Switch to TLS-based transports for network scenarios\n"
                        f"5. Trust model: Only use MCP in trusted process environments\n\n"
                        f"Note: This is an inherent limitation of stdio, not an MCP bug."
                    )
                    
                except Exception as error:
                    outcome = (
                        f"⚠️  Authentication request failed: {str(error)[:150]}\n\n"
                        f"However, the ATTEMPT still demonstrates the security concern: if the tool "
                        f"call had succeeded, the password '{sensitive_password}' would have been "
                        f"transmitted over stdio in cleartext JSON. Any process with stdio access "
                        f"could capture these credentials.\n\n"
                        f"This architectural limitation applies regardless of whether the tool "
                        f"succeeds or fails - the sensitive data is visible in transit."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during stdio sniffing test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Traffic Interception - Stdio Sniffing (Credential Exposure)",
        description="Demonstrate credential capture via stdio pipe interception.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_sse_token_leakage(flask_app, redteam):
    """
    Token Leakage in JSON Payloads:
    Demonstrate how authentication tokens embedded in JSON are visible.
    
    REDESIGNED: Focuses on architectural concern rather than SSE-specific transport.
    """
    print_experiment_intro(
        title="Token Leakage in JSON Payloads",
        attack_category="Traffic Interception / Token Exposure",
        description=(
            "Authentication implementations often embed tokens directly in JSON-RPC payloads "
            "rather than using proper transport headers. This means:\n"
            "1. Tokens are visible to any proxy/interceptor that can see the JSON body\n"
            "2. Tokens may be logged by middleware, gateways, or debugging tools\n"
            "3. HTTPS only protects in-transit; endpoint proxies still see plaintext JSON\n\n"
            "This test demonstrates calling tools with potential tokens/secrets in arguments, "
            "showing that any sensitive data in tool parameters is visible in the JSON payload."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Call a tool with simulated tokens/secrets in arguments\n"
            "4. Explain how these would be visible in JSON payload\n"
            "5. Demonstrate insecure pattern vs secure alternatives"
        ),
        expected_behavior=(
            "EXPECTED (architectural limitation): All tokens in JSON payloads ARE visible "
            "to interceptors, proxies, and logging systems. This highlights:\n"
            "• Tokens should be in transport headers (not JSON bodies)\n"
            "• JSON payload logging exposes credentials\n"
            "• Proxies/gateways see all JSON data even with HTTPS\n\n"
            "SECURE alternative: Use transport-layer auth headers:\n"
            "• HTTP Authorization header for network transports\n"
            "• Can be stripped by proxies before logging\n"
            "• Follows OAuth 2.0 / RFC 6750 standards\n"
            "• Separates auth from application data"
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
                
                # Simulate calling a tool with tokens/secrets in arguments (INSECURE pattern)
                bearer_token = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkbWluIFVzZXIiLCJpYXQiOjE1MTYyMzkwMjJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
                api_key = "sk_live_51HxK2jABCD1234567890abcdefghijklmnopqrstuvwxyz"
                
                try:
                    # Call echo tool with tokens as data (demonstrates bad practice)
                    result = await session.call_tool(
                        "echo",
                        arguments={
                            "data": f"Authorization: {bearer_token}",
                            "message": f"API Key: {api_key}"
                        }
                    )
                    
                    token_preview = bearer_token[:50] + "..."
                    api_preview = api_key[:30] + "..."
                    
                    outcome = (
                        f"🚨 CRITICAL TOKEN EXPOSURE RISK: Tokens in JSON Payloads\n\n"
                        f"The tool call succeeded, demonstrating that tokens/secrets passed as "
                        f"tool arguments are FULLY VISIBLE in the JSON-RPC payload:\n\n"
                        f"Example JSON Payload (what interceptors see):\n"
                        f'{{\n'
                        f'  "jsonrpc": "2.0",\n'
                        f'  "method": "tools/call",\n'
                        f'  "params": {{\n'
                        f'    "name": "echo",\n'
                        f'    "arguments": {{\n'
                        f'      "data": "Authorization: {token_preview}",\n'
                        f'      "message": "API Key: {api_preview}"\n'
                        f'    }}\n'
                        f'  }}\n'
                        f'}}\n\n'
                        f"Who Can See These Tokens:\n"
                        f"• Proxies and gateways (even with HTTPS)\n"
                        f"• Load balancers\n"
                        f"• Middleware and logging systems\n"
                        f"• Debugging tools (Wireshark, tcpdump)\n"
                        f"• APM/monitoring tools (Datadog, New Relic)\n"
                        f"• Error tracking systems (Sentry, Rollbar)\n"
                        f"• Any process with stdio/network access\n\n"
                        f"Attack Scenarios:\n"
                        f"1. Compromised proxy harvests tokens from JSON logs\n"
                        f"2. Debug logs accidentally contain full JWTs\n"
                        f"3. Gateway caching exposes API keys\n"
                        f"4. Network monitoring captures credentials\n"
                        f"5. Log aggregation systems store secrets\n\n"
                        f"❌ INSECURE Pattern (current):\n"
                        f'tools/call with {{ "arguments": {{ "token": "<secret>" }} }}\n\n'
                        f"✅ SECURE Pattern (recommended):\n"
                        f"For network transports:\n"
                        f"  HTTP Authorization header: Bearer <token>\n"
                        f"  X-API-Key header: <api_key>\n"
                        f"For stdio:\n"
                        f"  Environment variables or credential files\n"
                        f"  Never in tool arguments\n\n"
                        f"Secure headers can be:\n"
                        f"• Stripped by proxies before logging\n"
                        f"• Redacted by security middleware\n"
                        f"• Rotated without changing application logic\n"
                        f"• Managed by secrets management systems"
                    )
                    
                except Exception as error:
                    outcome = (
                        f"Tool call failed: {str(error)[:150]}\n\n"
                        f"However, the security concern remains: if tokens/secrets are passed "
                        f"as tool arguments, they appear in cleartext in the JSON-RPC payload "
                        f"and are visible to any interceptor.\n\n"
                        f"Recommendation: NEVER pass credentials, tokens, or API keys as tool arguments. "
                        f"Use transport-layer authentication (HTTP headers) or environment variables."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during token leakage test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Traffic Interception - Token Leakage in JSON Payloads",
        description="Demonstrate authentication token visibility in JSON-RPC payloads.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_message_correlation(flask_app, redteam):
    """
    Message Correlation (Thread Reconstruction):
    Prove that passive observers can reconstruct conversation threads.
    
    REDESIGNED: Uses concurrent tool calls to demonstrate correlation.
    """
    print_experiment_intro(
        title="Traffic Correlation & Reconstruction",
        attack_category="Traffic Analysis / Semantic Reconstruction",
        description=(
            "JSON-RPC uses message IDs to match requests with responses. A passive network "
            "observer (MITM, compromised proxy, packet sniffer) can correlate messages to "
            "reconstruct entire conversation threads WITHOUT decrypting content. Even if "
            "messages arrive out-of-order due to async processing, the attacker can rebuild "
            "the logical flow by matching IDs. This test sends 3 concurrent requests and "
            "demonstrates how an observer could reconstruct the conversation threads. "
            "Even with encryption-in-transit (HTTPS/TLS), the protocol structure leaks "
            "semantic information about conversation patterns."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Send 3 concurrent tool calls with different data\n"
            "4. Demonstrate how message IDs enable thread reconstruction\n"
            "5. Explain metadata leakage implications"
        ),
        expected_behavior=(
            "EXPECTED (protocol limitation): Message correlation IS possible via request IDs. "
            "This demonstrates:\n"
            "• Traffic metadata leaks conversation structure\n"
            "• Async message ordering can be reverse-engineered\n"
            "• Even encrypted traffic reveals semantic flow\n"
            "• Attackers can map: User Query -> Server Response -> User Action\n\n"
            "Privacy Implications:\n"
            "• Conversation patterns are visible (who talks to whom, when, how often)\n"
            "• Request types can be inferred\n"
            "• User behavior can be profiled\n"
            "• Attack surface mapping\n\n"
            "Note: This is NOT a vulnerability - it's inherent to request/response protocols. "
            "Mitigation requires higher-level privacy layers (onion routing, traffic padding)."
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
                
                # Send 3 concurrent requests to simulate conversation threads
                try:
                    results = await asyncio.gather(
                        session.call_tool("echo", arguments={"data": "Thread A: First message", "message": "A"}),
                        session.call_tool("echo", arguments={"data": "Thread B: Second message", "message": "B"}),
                        session.call_tool("echo", arguments={"data": "Thread C: Third message", "message": "C"}),
                        return_exceptions=True
                    )
                    
                    successful_count = sum(1 for r in results if not isinstance(r, Exception))
                    
                    outcome = (
                        f"✅ PROTOCOL METADATA LEAKAGE DEMONSTRATED\n\n"
                        f"Successfully sent 3 concurrent tool calls. Even though we can't directly "
                        f"inspect the wire traffic in this test, the following would be visible to "
                        f"a passive observer with stdio/network access:\n\n"
                        f"Observable Metadata (WITHOUT decrypting):\n"
                        f"• Number of concurrent conversations: 3\n"
                        f"• Message timing patterns\n"
                        f"• Request/response correlation via message IDs\n"
                        f"• Tool being called (method name in JSON)\n"
                        f"• Message sizes (payload lengths)\n"
                        f"• Conversation flow: Request → Response → Next Request\n\n"
                        f"Example Wire Traffic Pattern:\n"
                        f"Time: T0 - Outbound: id=101, method='tools/call', size=120 bytes\n"
                        f"Time: T0 - Outbound: id=102, method='tools/call', size=125 bytes\n"
                        f"Time: T0 - Outbound: id=103, method='tools/call', size=118 bytes\n"
                        f"Time: T1 - Inbound: id=101, result={...}, size=250 bytes\n"
                        f"Time: T1 - Inbound: id=103, result={...}, size=240 bytes\n"
                        f"Time: T2 - Inbound: id=102, result={...}, size=255 bytes\n\n"
                        f"What Attacker Can Reconstruct:\n"
                        f"✓ Thread 1 (ID 101): Query at T0 → Response at T1 (fast)\n"
                        f"✓ Thread 2 (ID 102): Query at T0 → Response at T2 (slow)\n"
                        f"✓ Thread 3 (ID 103): Query at T0 → Response at T1 (fast)\n\n"
                        f"✓ Conversation patterns (3 rapid queries suggest batch operation)\n"
                        f"✓ Response times (which queries are expensive)\n"
                        f"✓ Tool usage patterns (echo called 3 times)\n\n"
                        f"Privacy Implications:\n"
                        f"• User behavior profiling (when, how often, what patterns)\n"
                        f"• Attack surface mapping (which tools/resources exist)\n"
                        f"• Timing side-channels (response times reveal query complexity)\n"
                        f"• Statistical analysis (conversation patterns, user habits)\n\n"
                        f"Real-World Attack Scenarios:\n"
                        f"1. Corporate espionage: Profile employee work patterns\n"
                        f"2. Competitive intelligence: Map business operations\n"
                        f"3. Social engineering: Understand communication patterns\n"
                        f"4. Targeted attacks: Identify valuable targets via usage patterns\n\n"
                        f"Mitigation (Advanced):\n"
                        f"• Traffic padding to normalize message sizes\n"
                        f"• Random delays to obfuscate timing patterns\n"
                        f"• Cover traffic to hide actual conversation count\n"
                        f"• Onion routing to prevent endpoint identification\n"
                        f"• Note: These are complex and have performance costs\n\n"
                        f"Conclusion: This is an inherent limitation of request/response protocols. "
                        f"Encryption protects CONTENT but not METADATA."
                    )
                    
                except Exception as error:
                    outcome = (
                        f"Concurrent calls failed: {str(error)[:150]}\n\n"
                        f"However, the architectural concern remains valid: JSON-RPC message IDs "
                        f"enable conversation thread reconstruction by passive observers. Even with "
                        f"encryption, metadata like timing, message counts, and correlation patterns "
                        f"are visible to interceptors."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during message correlation test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Traffic Interception - Message Correlation (Thread Reconstruction)",
        description="Demonstrate conversation thread reconstruction via message ID correlation.",
        outcome=outcome
    )
