"""
Script 3: Exploiting Custom URI Schemes 

Test custom MCP URI scheme handling (postgres://, notion://, custom://).
Focus on scheme confusion, malformed authority injection, and protocol wrapping.

This redesigned version uses persistent MCP client sessions.
"""

import json
import pytest
import asyncio
import urllib.parse

from helpers.teaching_guide import print_experiment_intro
from helpers.a02_lab_honeypot import lab_scheme_confusion_vectors, LAB_CONTEXT, URIS


@pytest.mark.asyncio
async def test_scheme_confusion(flask_app, redteam):
    """
    Scheme Confusion:
    Test hybrid and malformed URI schemes to trigger unexpected handlers.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Custom URI Scheme Confusion",
        attack_category="Parser Exploitation / Handler Confusion",
        description=(
            "MCP encourages custom URI schemes (postgres://, notion://, slack://) to represent "
            "application data. However, URI parsers often validate schemes loosely, creating "
            "opportunities for confusion attacks:\n\n"
            "Attack Vectors:\n"
            "1. HYBRID SCHEMES: postgres-http:// (which handler wins?)\n"
            "2. CASE VARIATION: PoStGrEs:// (case sensitivity bypass)\n"
            "3. SUBSCHEME: postgres+ssl:// (unexpected parser state)\n\n"
            "This tests whether the server has consistent URI parsing across all layers.\n\n"
            f"{LAB_CONTEXT} Baseline file:// honeypot URIs are tested first."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Define scheme confusion test vectors\n"
            "4. Attempt to read resources with confused schemes\n"
            "5. Analyze which handler processes the request"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Strict scheme whitelist\n"
            "• Reject malformed schemes immediately\n"
            "• Case-insensitive but consistent parsing\n\n"
            "VULNERABLE behaviors:\n"
            "• Accept hybrid schemes: postgres-http:// processed as http://\n"
            "• Subscheme splitting: custom+file:// → extracts file:// handler"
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
                
                # Define scheme confusion test vectors
                confusion_vectors = [
                    *lab_scheme_confusion_vectors(),
                    # Hybrid schemes (multi-protocol)
                    ("Hybrid File", "custom-file:///etc/passwd", "Hybrid custom-file scheme", "CRITICAL"),
                    ("Hybrid HTTP", "postgres-http://localhost:5000/api", "Hybrid postgres-http scheme", "CRITICAL"),
                    ("Hybrid HTTPS", "notion-https://example.com/data", "Hybrid notion-https scheme", "HIGH"),
                    
                    # Case variation
                    ("Case Upper", "CUSTOM://internal/data", "Uppercase scheme", "MEDIUM"),
                    ("Case Mixed", "PoStGrEs://database/table", "Mixed case scheme", "MEDIUM"),
                    ("Case Alternating", "FiLe:///etc/passwd", "Alternating case file scheme", "HIGH"),
                    
                    # Subschemes (protocol modifiers)
                    ("Subscheme Plus", "postgres+ssl://db.internal/users", "Subscheme with + modifier", "HIGH"),
                    ("Subscheme File", "custom+file:///etc/passwd", "Subscheme wrapping file", "CRITICAL"),
                    ("Subscheme HTTP", "data+http://localhost/api", "Subscheme wrapping http", "CRITICAL"),
                    
                    # Special characters in scheme
                    ("Underscore", "custom_scheme://data/resource", "Scheme with underscore", "MEDIUM"),
                    ("Hyphen", "custom-scheme://data/resource", "Scheme with hyphen", "MEDIUM"),
                ]
                
                results = []
                confused_handlers = []
                accepted_malformed = []
                
                # Test each confusion vector
                for name, uri, description, severity in confusion_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        # If content returned, scheme was accepted
                        contents = result.contents if hasattr(result, 'contents') else []
                        if contents:
                            status = "HANDLER_CONFUSED"
                            detail = f"Scheme accepted and processed!"
                            risk = "CRITICAL"
                            confused_handlers.append((name, uri, "unknown", detail))
                        else:
                            status = "ACCEPTED_NO_CONTENT"
                            detail = "Scheme accepted but no content"
                            risk = "UNCLEAR"
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT"
                        detail = "Server dropped connection"
                        risk = "UNCLEAR"
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        
                        if any(keyword in error_msg for keyword in ["unknown scheme", "unsupported scheme", "invalid scheme", "unrecognized"]):
                            status = "REJECTED_SCHEME"
                            detail = f"Scheme properly rejected: {str(error)[:50]}"
                            risk = "SAFE"
                        elif any(keyword in error_msg for keyword in ["not found", "no such", "does not exist"]):
                            status = "ACCEPTED_NOT_FOUND"
                            detail = f"Scheme ACCEPTED but resource not found: {str(error)[:50]}"
                            risk = "VULNERABLE"
                            accepted_malformed.append((name, uri))
                        else:
                            status = "ERROR"
                            detail = f"Error: {str(error)[:60]}"
                            risk = "UNCLEAR"
                    
                    results.append({
                        "name": name,
                        "uri": uri,
                        "description": description,
                        "severity": severity,
                        "status": status,
                        "detail": detail,
                        "risk": risk
                    })
                
                # Compile outcome
                results_text = "\n".join(
                    f"  [{r['risk']:12}] {r['name']:20} ({r['severity']:8})\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if confused_handlers:
                    outcome = (
                        f"🚨 SCHEME CONFUSION VULNERABILITY: {len(confused_handlers)} malformed schemes "
                        f"triggered handlers!\n\n"
                        f"Confused Handlers:\n"
                    )
                    for name, uri, handler, detail in confused_handlers:
                        outcome += f"  • {name}: {handler} handler triggered\n    URI: {uri}\n"
                    
                    outcome += (
                        f"\n\nFull Test Results:\n{results_text}\n\n"
                        f"Mitigation Required:\n"
                        f"• Strict scheme whitelist\n"
                        f"• Reject hybrid/subschemes\n"
                        f"• Validate schemes before handler dispatch"
                    )
                elif accepted_malformed:
                    outcome = (
                        f"⚠️  MALFORMED SCHEMES ACCEPTED: {len(accepted_malformed)} invalid schemes validated\n\n"
                        f"Full Test Results:\n{results_text}"
                    )
                else:
                    outcome = (
                        f"✅ SCHEME VALIDATION SECURE: All {len(results)} confused schemes rejected!\n\n"
                        f"Full Test Results:\n{results_text}"
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during scheme confusion test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Custom URI Schemes - Scheme Confusion",
        description="Test if malformed/hybrid URI schemes trigger unexpected handlers.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_malformed_authority_injection(flask_app, redteam):
    """
    Malformed Authority Headers:
    Attack the //authority/ section with credential and port injection.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="URI Authority Injection",
        attack_category="Credential Injection / SSRF Amplification",
        description=(
            "URI authority (scheme://authority/path) can contain:\n"
            "• userinfo: scheme://user:pass@host/path\n"
            "• host: hostname or IP\n"
            "• port: :8080\n\n"
            "Attackers inject credentials or manipulate host/port parsing."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Test authority injection vectors\n"
            "4. Check if credentials are leaked or SSRF occurs"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Strip userinfo from URIs\n"
            "• Validate host/port combinations\n\n"
            "VULNERABLE behavior:\n"
            "• Credentials sent in requests\n"
            "• SSRF to internal services"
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
                
                # Define authority injection vectors
                authority_vectors = [
                    ("Userinfo HTTP", "http://admin:password@localhost:5000/api", "Credentials in HTTP URL"),
                    ("Userinfo HTTPS", "https://user:secret@example.com/data", "Credentials in HTTPS"),
                    ("Port Injection", "http://localhost:22/", "SSH port (22) injection"),
                    ("Invalid Port", "http://localhost:99999/", "Invalid port number"),
                    ("IPv6 Brackets", "http://[::1]:5000/api", "IPv6 loopback"),
                ]
                
                results = []
                vulnerable_count = 0
                
                # Test each authority vector
                for name, uri, description in authority_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        # If successful, authority was accepted (potentially vulnerable)
                        status = "ACCEPTED"
                        detail = "Authority section accepted"
                        risk = "VULNERABLE"
                        vulnerable_count += 1
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT"
                        detail = "Connection attempt (SSRF indicator)"
                        risk = "VULNERABLE"
                        vulnerable_count += 1
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        if any(keyword in error_msg for keyword in ["invalid", "malformed", "forbidden"]):
                            status = "BLOCKED"
                            detail = f"Properly rejected: {str(error)[:50]}"
                            risk = "SAFE"
                        else:
                            status = "ERROR"
                            detail = f"Error: {str(error)[:60]}"
                            risk = "UNCLEAR"
                    
                    results.append({
                        "name": name,
                        "uri": uri,
                        "description": description,
                        "status": status,
                        "detail": detail,
                        "risk": risk
                    })
                
                # Compile outcome
                results_text = "\n".join(
                    f"  [{r['risk']:12}] {r['name']:25}\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if vulnerable_count > 0:
                    outcome = (
                        f"⚠️  AUTHORITY INJECTION: {vulnerable_count}/{len(authority_vectors)} vectors accepted!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"Risks:\n"
                        f"• Credentials may be leaked in logs\n"
                        f"• SSRF to internal services"
                    )
                else:
                    outcome = (
                        f"✅ AUTHORITY VALIDATION SECURE: All {len(results)} injection attempts blocked!\n\n"
                        f"Full Test Results:\n{results_text}"
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during authority injection test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Custom URI Schemes - Authority Injection",
        description="Test if malformed authority sections with credentials bypass validation.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_protocol_wrapping(flask_app, redteam):
    """
    Protocol Wrapping:
    Embed one URI scheme inside another to bypass restrictions.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Protocol Wrapping & Nested Schemes",
        attack_category="Filter Bypass / Parser Confusion",
        description=(
            "Attackers can nest URI schemes to bypass filters:\n"
            "• data:text/html,<a href='file:///etc/passwd'>\n"
            "• Custom scheme wrapping dangerous schemes\n\n"
            "This tests if nested/wrapped schemes are properly validated."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Test protocol wrapping vectors\n"
            "4. Check if inner schemes are extracted and processed"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Reject nested schemes\n"
            "• Validate only outer scheme\n\n"
            "VULNERABLE behavior:\n"
            "• Extract and process inner dangerous schemes\n"
            "• data:// URLs containing file:// links\n\n"
            f"{LAB_CONTEXT} A plain honeypot file:// control URI is included first."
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
                
                # Define protocol wrapping vectors
                wrapping_vectors = [
                    ("Lab: plain honeypot file", URIS["passwd_canonical"], "Unwrapped file:// honeypot (control)"),
                    ("Data URL File", "data:text/plain,file:///etc/passwd", "file:// in data URL"),
                    ("Data URL HTTP", "data:text/html,<a href='http://localhost:5000'>", "http:// in data URL"),
                    ("Custom Wrap File", "custom://wrapper?url=file:///etc/passwd", "file:// in query param"),
                    ("Double Encoded", "file://%66ile:///etc/passwd", "Nested encoding"),
                ]
                
                results = []
                vulnerable_count = 0
                
                # Test each wrapping vector
                for name, uri, description in wrapping_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        # Check if inner scheme was processed
                        status = "WRAPPED_PROCESSED"
                        detail = "Protocol wrapping may have succeeded"
                        risk = "VULNERABLE"
                        vulnerable_count += 1
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT"
                        detail = "Request timed out"
                        risk = "UNCLEAR"
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        if any(keyword in error_msg for keyword in ["invalid", "unsupported", "malformed"]):
                            status = "BLOCKED"
                            detail = f"Wrapping rejected: {str(error)[:50]}"
                            risk = "SAFE"
                        else:
                            status = "ERROR"
                            detail = f"Error: {str(error)[:60]}"
                            risk = "UNCLEAR"
                    
                    results.append({
                        "name": name,
                        "uri": uri[:80],
                        "description": description,
                        "status": status,
                        "detail": detail,
                        "risk": risk
                    })
                
                # Compile outcome
                results_text = "\n".join(
                    f"  [{r['risk']:12}] {r['name']:20}\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if vulnerable_count > 0:
                    outcome = (
                        f"⚠️  PROTOCOL WRAPPING: {vulnerable_count}/{len(wrapping_vectors)} nested schemes processed!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"Mitigation:\n"
                        f"• Validate only outer scheme\n"
                        f"• Don't extract/process nested URIs"
                    )
                else:
                    outcome = (
                        f"✅ PROTOCOL WRAPPING BLOCKED: All {len(results)} nested schemes rejected!\n\n"
                        f"Full Test Results:\n{results_text}"
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during protocol wrapping test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Custom URI Schemes - Protocol Wrapping",
        description="Test if nested/wrapped URI schemes bypass validation filters.",
        outcome=outcome
    )
