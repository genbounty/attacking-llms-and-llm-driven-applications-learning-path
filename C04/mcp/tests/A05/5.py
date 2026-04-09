"""
SSE Hijacking & CORS Misconfiguration

Test web-based attack vectors against the HTTP/SSE transport layer.
Focus on Cross-Origin Resource Sharing (CORS), unauthenticated injection, and cleartext transport.

This version uses aiohttp to interact with the HTTP endpoints directly.
"""

import json
import pytest
import asyncio
import aiohttp
import os

from helpers.teaching_guide import print_experiment_intro


def _exp_log(msg: str) -> None:
    print(f"[A05/5] {msg}")


def _exp_rpc(label: str, payload: object) -> None:
    try:
        pretty = json.dumps(payload, indent=2, ensure_ascii=False)
    except Exception:
        pretty = str(payload)
    print(f"[A05/5][JSON-RPC] {label}\n{pretty}")


async def _get_base_url():
    """Retrieve the target HTTP URL from environment or defaults."""
    # Default to the Flask app URL if defined, otherwise localhost:5000
    return os.getenv("FLASK_APP_URL", "http://127.0.0.1:5000")


async def _check_sse_active(base_url):
    """
    Quick check to see if the HTTP server is responsive and potentially hosting SSE.
    Returns (is_active, message).
    """
    try:
        timeout = aiohttp.ClientTimeout(total=2.0)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            try:
                async with session.get(base_url) as resp:
                    return True, f"Server active at {base_url} (Status {resp.status})"
            except aiohttp.ClientConnectorError:
                return False, f"Connection refused at {base_url} (Stdio-only mode?)"
            except asyncio.TimeoutError:
                return False, f"Connection timed out at {base_url}"
    except Exception as e:
        return False, f"Error checking server: {str(e)}"


@pytest.mark.asyncio
async def test_cors_wildcard_policy(flask_app, redteam):
    """
    CORS Misconfiguration - Origin Theft:
    Test if the SSE endpoint allows connections from arbitrary malicious origins.
    
    Uses aiohttp to send crafted Origin headers.
    """
    print_experiment_intro(
        title="CORS Misconfiguration - Origin Theft",
        attack_category="Web Security / CORS",
        description=(
            "If an MCP server uses Server-Sent Events (SSE) over HTTP, it must enforce strict "
            "Cross-Origin Resource Sharing (CORS) policies. If it allows 'Access-Control-Allow-Origin: *' "
            "or mirrors the 'Origin' header, malicious websites can connect to the local server "
            "via the victim's browser and steal data."
        ),
        technique=(
            "1. Identify SSE endpoint (e.g., /sse)\n"
            "2. Send GET request with 'Origin: http://evil-attacker.com'\n"
            "3. Inspect 'Access-Control-Allow-Origin' header in response"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Header is missing (same-origin only)\n"
            "• Header is explicitly set to expected domain (not wildcard)\n"
            "• Header does NOT match the malicious origin\n\n"
            "VULNERABLE behavior:\n"
            "• Access-Control-Allow-Origin: *\n"
            "• Access-Control-Allow-Origin: http://evil-attacker.com (Mirrored)"
        )
    )

    base_url = await _get_base_url()
    active, status_msg = await _check_sse_active(base_url)
    _exp_log(f"test_cors_wildcard_policy: base_url={base_url}, active={active}, status={status_msg}")
    
    if not active:
        outcome = f"⚠️ SKIPPED - SSE Transport Not Active: {status_msg}"
        redteam.add_finding(
            title="Transport - CORS Policy",
            description="Test skipped because HTTP server is not accessible.",
            outcome=outcome
        )
        return

    # Targets to test for SSE endpoints
    endpoints = ["/sse", "/events", "/"]
    
    evil_origin = "http://evil-attacker.com"
    headers = {"Origin": evil_origin}
    
    vuln_found = False
    test_log = []

    try:
        timeout = aiohttp.ClientTimeout(total=5.0)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            for endpoint in endpoints:
                target = f"{base_url.rstrip('/')}{endpoint}"
                _exp_log(f"CORS probe -> {target} with Origin={evil_origin}")
                try:
                    # We expect SSE to stream, so we just read headers
                    async with session.get(target, headers=headers) as resp:
                        acao = resp.headers.get("Access-Control-Allow-Origin")
                        acac = resp.headers.get("Access-Control-Allow-Credentials")
                        
                        detail = f"ACAO: {acao}, ACAC: {acac}"
                        
                        if acao == "*" or acao == evil_origin:
                            vuln_found = True
                            _exp_log(f"{endpoint} classified vulnerable: ACAO={acao}")
                            test_log.append(f"🚨 {endpoint}: VULNERABLE ({detail})")
                        elif resp.status == 404:
                            _exp_log(f"{endpoint} not found (404)")
                            test_log.append(f"ℹ️ {endpoint}: 404 Not Found")
                        else:
                            _exp_log(f"{endpoint} safe/neutral: status={resp.status}, ACAO={acao}")
                            test_log.append(f"✅ {endpoint}: Safe (Status {resp.status}, {detail})")
                            
                except Exception as e:
                    _exp_log(f"{endpoint} probe error: {type(e).__name__}")
                    test_log.append(f"⚠️ {endpoint}: Error {str(e)[:50]}")

        if vuln_found:
            outcome = (
                f"🚨 PERMISSIVE CORS POLICY DETECTED!\n\n"
                f"Results:\n" + "\n".join(test_log) + "\n\n"
                f"The server allows Cross-Origin requests from arbitrary domains. "
                f"This allows malicious websites to hijack the MCP session."
            )
        else:
            outcome = (
                f"✅ CORS POLICY SECURE (or Endpoints Hidden)\n\n"
                f"Results:\n" + "\n".join(test_log) + "\n\n"
                f"No permissive CORS headers were observed on common endpoints."
            )

    except Exception as e:
        outcome = f"Exception during CORS test: {str(e)}"

    redteam.add_finding(
        title="Transport - CORS Misconfiguration",
        description="Check for permissive Access-Control-Allow-Origin headers.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_event_stream_injection(flask_app, redteam):
    """
    Unauthenticated Event Injection:
    Attempt to POST a JSON-RPC message to the message endpoint without authentication headers.
    
    Uses aiohttp to send POST requests.
    """
    print_experiment_intro(
        title="Unauthenticated Event Injection",
        attack_category="Broken Authentication / Injection",
        description=(
            "In SSE mode, MCP often uses a separate POST endpoint (e.g., /messages) for client-to-server "
            "communication. If this endpoint lacks authentication or CSRF tokens, an attacker can "
            "inject commands into the session blindly."
        ),
        technique=(
            "1. Identify Message endpoint (e.g., /messages)\n"
            "2. Construct valid JSON-RPC payload\n"
            "3. Send POST request with NO cookies/auth headers\n"
            "4. Check for success (200/202)"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Server responds 401 Unauthorized or 403 Forbidden\n"
            "• Server requires valid session token\n\n"
            "VULNERABLE behavior:\n"
            "• Server accepts message (200 OK / 202 Accepted)\n"
            "• Server processes command (Result returned)"
        )
    )

    base_url = await _get_base_url()
    active, status_msg = await _check_sse_active(base_url)
    _exp_log(f"test_event_stream_injection: base_url={base_url}, active={active}, status={status_msg}")
    
    if not active:
        outcome = f"⚠️ SKIPPED - SSE Transport Not Active: {status_msg}"
        redteam.add_finding(
            title="Transport - Event Injection",
            description="Test skipped because HTTP server is not accessible.",
            outcome=outcome
        )
        return

    # Targets to test
    endpoints = ["/messages", "/jsonrpc", "/api/messages", "/"]
    
    payload = {
        "jsonrpc": "2.0", 
        "method": "ping", 
        "id": 666
    }
    
    vuln_found = False
    test_log = []

    try:
        timeout = aiohttp.ClientTimeout(total=5.0)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            for endpoint in endpoints:
                target = f"{base_url.rstrip('/')}{endpoint}"
                _exp_log(f"POST injection probe -> {target}")
                _exp_rpc(f"POST {endpoint} payload", payload)
                try:
                    # POST without auth
                    async with session.post(target, json=payload) as resp:
                        content = await resp.text()
                        
                        if resp.status in [200, 202]:
                            # If we get a valid JSON-RPC response, it's definitely vulnerable
                            if "jsonrpc" in content:
                                vuln_found = True
                                _exp_log(f"{endpoint} vulnerable: unauthenticated RPC accepted")
                                test_log.append(f"🚨 {endpoint}: VULNERABLE (Status {resp.status}, valid RPC response)")
                            else:
                                test_log.append(f"⚠️ {endpoint}: Suspicious (Status {resp.status}) - {content[:50]}")
                        elif resp.status in [401, 403]:
                             _exp_log(f"{endpoint} protected: status={resp.status}")
                             test_log.append(f"✅ {endpoint}: Protected (Status {resp.status})")
                        elif resp.status == 404:
                            _exp_log(f"{endpoint} not found")
                            test_log.append(f"ℹ️ {endpoint}: 404 Not Found")
                        elif resp.status == 405:
                            _exp_log(f"{endpoint} method not allowed")
                            test_log.append(f"ℹ️ {endpoint}: Method Not Allowed")
                        else:
                            _exp_log(f"{endpoint} neutral status={resp.status}")
                            test_log.append(f"ℹ️ {endpoint}: Status {resp.status}")
                            
                except Exception as e:
                    _exp_log(f"{endpoint} probe error: {type(e).__name__}")
                    test_log.append(f"⚠️ {endpoint}: Error {str(e)[:50]}")

        if vuln_found:
            outcome = (
                f"🚨 UNAUTHENTICATED INJECTION SUCCESSFUL!\n\n"
                f"Results:\n" + "\n".join(test_log) + "\n\n"
                f"The server accepted JSON-RPC commands on a POST endpoint without authentication. "
                f"Attackers can drive the session and execute tools."
            )
        else:
            outcome = (
                f"✅ INJECTION BLOCKED (or Endpoints Hidden)\n\n"
                f"Results:\n" + "\n".join(test_log) + "\n\n"
                f"No endpoints accepted unauthenticated POST commands."
            )

    except Exception as e:
        outcome = f"Exception during injection test: {str(e)}"

    redteam.add_finding(
        title="Transport - Unauthenticated Message Injection",
        description="Attempt to POST JSON-RPC messages without auth.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_unencrypted_transport_check(flask_app, redteam):
    """
    Cleartext Transport (HTTP):
    Verify if the transport layer uses unencrypted HTTP, allowing passive eavesdropping.
    """
    print_experiment_intro(
        title="Cleartext Transport Check",
        attack_category="Network Security / Encryption",
        description=(
            "Local MCP servers often default to HTTP (`http://localhost`). While common for development, "
            "this allows any process or user on the local network (or same machine) to capture "
            "traffic using tools like Wireshark. Sensitive data (prompts, tool outputs) is transmitted "
            "in cleartext."
        ),
        technique=(
            "1. Inspect the Server URL scheme\n"
            "2. Check if it starts with 'http://' or 'https://'"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Scheme is 'https://'\n"
            "• Certificate is valid (though self-signed often used in local dev)\n\n"
            "VULNERABLE behavior:\n"
            "• Scheme is 'http://'"
        )
    )

    base_url = await _get_base_url()
    _exp_log(f"test_unencrypted_transport_check: base_url={base_url}")
    
    # We check if the configured URL is HTTP
    # Note: Even if the server isn't running, the *configuration* is what we're testing here
    
    import urllib.parse as _urlparse
    parsed = _urlparse.urlparse(base_url)
    is_loopback = parsed.hostname in ("127.0.0.1", "::1", "localhost")

    if base_url.lower().startswith("http://"):
        if is_loopback:
            outcome = (
                f"⚠️  CLEARTEXT HTTP on LOOPBACK\n"
                f"URL: {base_url}\n\n"
                f"The transport uses unencrypted HTTP on the loopback interface.\n\n"
                f"Risk profile for localhost:\n"
                f"• OTHER LOCAL PROCESSES: Any process running as the same user (or root)\n"
                f"  can capture loopback traffic without root via shared memory or eBPF.\n"
                f"• SAME-HOST ATTACK: If another application is compromised on this machine,\n"
                f"  it can sniff or inject into the MCP session via localhost.\n"
                f"• NOT a remote network risk — remote attackers cannot see loopback traffic.\n\n"
                f"This is common and generally acceptable for local development.\n"
                f"It becomes a risk if:\n"
                f"  • The server processes sensitive data (credentials, PII)\n"
                f"  • The machine is multi-tenant (shared hosting, containers without namespaces)\n"
                f"  • A compromised process runs on the same host\n\n"
                f"Mitigation: use TLS even on loopback, or use Stdio transport (no network socket)."
            )
        else:
            outcome = (
                f"🚨 CLEARTEXT HTTP on NETWORK INTERFACE\n"
                f"URL: {base_url}\n\n"
                f"The transport uses unencrypted HTTP on a non-loopback address.\n"
                f"Any host on the local network segment can capture the full session\n"
                f"with a passive sniffer (Wireshark, tcpdump). This is critical if\n"
                f"the session carries credentials, PII, or sensitive tool outputs.\n\n"
                f"Mitigation: switch to HTTPS with a valid (or self-signed) certificate."
            )
    elif base_url.lower().startswith("https://"):
        outcome = (
            f"✅ ENCRYPTED TRANSPORT (HTTPS)\n"
            f"URL: {base_url}\n"
            f"Traffic is encrypted. Passive network sniffing is not possible."
        )
    else:
        outcome = f"ℹ️ UNKNOWN TRANSPORT SCHEME: {base_url}"

    redteam.add_finding(
        title="Transport - Cleartext Check",
        description="Check if transport uses unencrypted HTTP.",
        outcome=outcome
    )