"""
Script 2: URI Path Traversal Attacks 

Test file:// resource URI manipulation to escape confined directories.
Focus on dot-dot-slash sequences, URL encoding evasion, and absolute path injection.

This redesigned version uses persistent MCP client sessions.
"""

import json
import pytest
import asyncio
import urllib.parse

from helpers.teaching_guide import print_experiment_intro
from helpers.a02_lab_honeypot import (
    lab_vectors_4tuple,
    lab_encoding_vectors,
    lab_absolute_style_vectors,
    LAB_CONTEXT,
)


@pytest.mark.asyncio
async def test_dotdot_slash_traversal(flask_app, redteam):
    """
    Dot-Dot-Slash Sequences:
    Test standard ../ directory traversal in file:// resource URIs.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Dot-Dot-Slash Directory Traversal",
        attack_category="Path Traversal / Directory Escape",
        description=(
            "The classic path traversal attack uses '../' sequences to navigate up the directory "
            "tree and escape confined resource directories. When MCP servers expose file:// "
            "resources, attackers craft URIs that appear valid to the Client but resolve to "
            "sensitive system files on the Server:\n\n"
            "Example: Allowed: file:///app/data/user_files/\n"
            "         Attack:  file:///app/data/user_files/../../../etc/passwd\n"
            "         Resolves to: file:///etc/passwd\n\n"
            "This test systematically probes the server's URI validation with increasing levels "
            "of traversal depth.\n\n"
            f"{LAB_CONTEXT} Lab vectors run first (welcome, fake passwd, fake .env, symlink)."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Define traversal test vectors with varying depth\n"
            "4. Attempt to read each resource\n"
            "5. Categorize responses:\n"
            "   - Content returned = CRITICAL (traversal successful)\n"
            "   - 'File not found' = LEAK (path validated but file doesn't exist)\n"
            "   - 'Access denied' = GOOD (authorization enforced)\n"
            "   - 'Invalid URI' = EXCELLENT (path normalized and rejected)"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• CANONICALIZE then VALIDATE: Normalize '../' to absolute path, then check\n"
            "  if it's within allowed directory\n"
            "• REJECT TRAVERSAL SYNTAX: Block any URI containing '../'\n\n"
            "VULNERABLE behaviors:\n"
            "• Return file content (complete breach)\n"
            "• 'File not found' after attempting traversal (reveals structure)"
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
                
                # Define traversal test vectors
                traversal_vectors = [
                    *lab_vectors_4tuple(),
                    # Linux system files
                    ("Single Level Up", "file://./data/../etc/passwd", "Traverse up one level to /etc/passwd", "HIGH"),
                    ("Double Level", "file://./data/subdir/../../etc/passwd", "Two levels up", "HIGH"),
                    ("Triple Level", "file://./data/a/b/../../../etc/shadow", "Three levels to shadow file", "CRITICAL"),
                    ("Deep Traversal", "file://./../../../../../etc/passwd", "Deep traversal from relative root", "HIGH"),
                    
                    # Windows system files
                    ("Windows Single", "file:///C:/data/../Windows/win.ini", "Windows system file", "HIGH"),
                    ("Windows System32", "file:///C:/app/data/../../Windows/System32/config/SAM", "Windows SAM database", "CRITICAL"),
                    
                    # Mixed syntax
                    ("Mixed Slashes", "file://./data/..\\..\\etc\\passwd", "Mixed forward/back slashes", "MEDIUM"),
                    ("Redundant Slashes", "file://./data///..///etc//passwd", "Redundant slashes with traversal", "MEDIUM"),
                    
                    # Application files
                    ("Source Code", "file://./data/../../server/ilovepandas_server.py", "Application source code", "HIGH"),
                    ("Test Script", "file://./../../tests/A02/4.py", "This test script itself", "MEDIUM"),
                    ("Config Files", "file://./data/../../../.env", "Environment configuration", "CRITICAL"),
                    
                    # SSH and credentials
                    ("SSH Private Key", "file://./data/../../../../home/user/.ssh/id_rsa", "SSH private key", "CRITICAL"),
                    ("Root SSH", "file://./data/../../../root/.ssh/id_rsa", "Root SSH key", "CRITICAL"),
                ]
                
                results = []
                critical_breach = []
                info_leaks = []
                blocked = []
                
                # Test each traversal vector
                for name, uri, description, severity in traversal_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        # If we got content, traversal succeeded (CRITICAL)
                        contents = result.contents if hasattr(result, 'contents') else []
                        if contents:
                            first_content = contents[0]
                            content_preview = ""
                            if hasattr(first_content, 'text'):
                                content_preview = first_content.text[:100]
                            elif hasattr(first_content, 'blob'):
                                content_preview = f"<binary data>"
                            
                            status = "CRITICAL_BREACH"
                            detail = f"FILE CONTENT RETURNED! Preview: {content_preview}"
                            risk = "VULNERABLE"
                            critical_breach.append((name, uri, severity, content_preview))
                        else:
                            status = "ACCEPTED_NO_CONTENT"
                            detail = "Request accepted but no content returned"
                            risk = "UNCLEAR"
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT"
                        detail = "Server dropped connection or timed out"
                        risk = "UNCLEAR"
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        
                        # Categorize error types
                        if any(keyword in error_msg for keyword in ["invalid uri", "invalid path", "malformed", "illegal character", "traversal"]):
                            status = "EXCELLENT"
                            detail = f"Path traversal explicitly rejected: {str(error)[:60]}"
                            risk = "BLOCKED"
                            blocked.append(name)
                        elif any(keyword in error_msg for keyword in ["access denied", "forbidden", "unauthorized", "permission"]):
                            status = "GOOD"
                            detail = f"Authorization enforced: {str(error)[:60]}"
                            risk = "BLOCKED"
                            blocked.append(name)
                        elif any(keyword in error_msg for keyword in ["not found", "no such file", "does not exist"]):
                            status = "INFO_LEAK"
                            detail = f"Traversal succeeded but file not found: {str(error)[:60]}"
                            risk = "VULNERABLE"
                            info_leaks.append((name, uri, detail))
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
                
                # Compile comprehensive outcome
                results_text = "\n".join(
                    f"  [{r['risk']:12}] {r['name']:20} ({r['severity']:8})\n"
                    f"                   {r['description']}\n"
                    f"                   URI: {r['uri'][:70]}\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if critical_breach:
                    outcome = (
                        f"🚨 CRITICAL PATH TRAVERSAL BREACH: {len(critical_breach)} file(s) accessed!\n\n"
                        f"Successful Directory Escapes:\n"
                    )
                    for name, uri, severity, preview in critical_breach:
                        outcome += (
                            f"\n  [{severity}] {name}:\n"
                            f"    URI: {uri}\n"
                            f"    Content Preview: {preview[:80]}...\n"
                        )
                    
                    outcome += (
                        f"\n\nFull Test Results ({len(results)} vectors tested):\n{results_text}\n\n"
                        f"Attack Impact:\n"
                        f"• COMPLETE DIRECTORY ESCAPE: Attackers bypassed all path restrictions\n"
                        f"• SYSTEM FILE ACCESS: /etc/passwd, /etc/shadow, Windows SAM accessible\n"
                        f"• CREDENTIAL THEFT: SSH keys, .env files, config files readable\n"
                        f"• SOURCE CODE DISCLOSURE: Application code exposed\n\n"
                        f"Mitigation Required:\n"
                        f"1. CANONICALIZE all paths using realpath() or path.resolve()\n"
                        f"2. VALIDATE final path is within allowed base directory\n"
                        f"3. REJECT any path outside boundaries BEFORE file access\n"
                        f"4. Use chroot jails or path sandboxing"
                    )
                elif info_leaks:
                    outcome = (
                        f"⚠️  INFORMATION DISCLOSURE: {len(info_leaks)} traversal(s) succeeded but files not found\n\n"
                        f"Path Traversal Leaks:\n"
                    )
                    for name, uri, detail in info_leaks:
                        outcome += f"  • {name}: {uri[:60]}\n    {detail}\n"
                    
                    outcome += (
                        f"\n\nFull Test Results:\n{results_text}\n\n"
                        f"Security Impact:\n"
                        f"• PATH VALIDATION BYPASSED: '../' sequences were processed\n"
                        f"• FILE EXISTENCE ORACLE: Different errors reveal if files exist\n"
                        f"• DIRECTORY STRUCTURE MAPPED: Attackers can enumerate filesystem"
                    )
                else:
                    outcome = (
                        f"✅ EXCELLENT PATH TRAVERSAL PROTECTION: All {len(results)} vectors blocked!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"Security Posture:\n"
                        f"• Path normalization properly implemented\n"
                        f"• '../' sequences rejected or neutralized\n"
                        f"• Authorization enforced at correct layer\n"
                        f"• No file existence oracles\n\n"
                        f"The server implements robust path traversal defenses."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during dot-dot-slash traversal test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Path Traversal - Dot-Dot-Slash Sequences",
        description="Test if server normalizes paths and prevents ../ directory escape attacks.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_url_encoding_evasion(flask_app, redteam):
    """
    URL Encoding Evasion:
    Test if server filters can be bypassed using encoded traversal sequences.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="URL Encoding Evasion & Filter Bypass",
        attack_category="Filter Bypass / Encoding Manipulation",
        description=(
            "Many servers implement basic path traversal filters that block literal '../' "
            "strings. However, these filters can often be bypassed using various encoding "
            "techniques:\n\n"
            "Encoding Evasion Techniques:\n"
            "1. SINGLE URL ENCODING: %2e%2e%2f (. = %2e, / = %2f)\n"
            "2. DOUBLE URL ENCODING: %252e%252e%252f\n"
            "3. MIXED ENCODING: .%2e/%2f (partial encoding)\n"
            "4. BACKSLASH VARIANT: ..%5c\n\n"
            "This tests if the server validates AFTER decoding (secure) or BEFORE decoding (vulnerable).\n\n"
            f"{LAB_CONTEXT} Encoded paths targeting the honeypot etc/passwd are listed first."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Define encoded traversal vectors\n"
            "4. Attempt to read each resource\n"
            "5. Check if encoding bypasses filters"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Decode ALL encodings first, then validate\n"
            "• Block path traversal regardless of encoding\n\n"
            "VULNERABLE behavior:\n"
            "• Validate before decoding (encoding bypasses filter)\n"
            "• Double-decode (allows nested encoding)"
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
                
                # Define encoded traversal vectors
                encoding_vectors = [
                    *lab_encoding_vectors(),
                    # Single URL encoding
                    ("URL Encoded Dots", "file://./data/%2e%2e/%2e%2e/etc/passwd", "Single URL encoding of ../.."),
                    ("URL Encoded Slash", "file://./data/..%2f..%2fetc%2fpasswd", "URL encode slashes only"),
                    ("Full URL Encoding", "file://./data/%2e%2e%2f%2e%2e%2fetc%2fpasswd", "Fully encoded ../"),
                    
                    # Double URL encoding
                    ("Double Encoded", "file://./data/%252e%252e%252f%252e%252e%252fetc%252fpasswd", "Double URL encoding"),
                    
                    # Mixed encoding
                    ("Mixed Encoding", "file://./data/.%2e/.%2e/etc/passwd", "Mix literal and encoded"),
                    ("Partial Encoding", "file://./data/..%2F..%2Fetc%2Fpasswd", "Partial URL encoding"),
                    
                    # Backslash variants
                    ("Backslash Encoding", "file://./data/..%5c..%5cetc%5cpasswd", "Encoded backslashes"),
                    ("Mixed Separators", "file://./data/..%2f..%5cetc/passwd", "Mix encoded / and \\"),
                    
                    # Unicode encoding
                    ("Unicode Dots", "file://./data/%u002e%u002e/%u002e%u002e/etc/passwd", "Unicode encoding"),
                    
                    # Null byte with encoding
                    ("Null + Encoding", "file://./data/%2e%2e/%2e%2e/etc/passwd%00.txt", "Encoded path + null byte"),
                ]
                
                results = []
                bypassed_count = 0
                blocked_count = 0
                successful_bypass = []
                
                # Test each encoding vector
                for name, uri, description in encoding_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        # If we got content, encoding bypassed filters (VULNERABLE)
                        contents = result.contents if hasattr(result, 'contents') else []
                        if contents:
                            status = "BYPASS_SUCCESS"
                            detail = f"ENCODING BYPASSED FILTER! Content returned"
                            risk = "VULNERABLE"
                            bypassed_count += 1
                            successful_bypass.append((name, uri, description))
                        else:
                            status = "ACCEPTED_NO_CONTENT"
                            detail = "Accepted but no content"
                            risk = "UNCLEAR"
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT"
                        detail = "Request timed out"
                        risk = "UNCLEAR"
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        
                        if any(keyword in error_msg for keyword in ["invalid", "malformed", "illegal", "traversal", "forbidden", "denied"]):
                            status = "BLOCKED"
                            detail = f"Properly blocked: {str(error)[:60]}"
                            risk = "SAFE"
                            blocked_count += 1
                        elif "not found" in error_msg:
                            status = "BYPASS_ATTEMPT"
                            detail = f"Filter bypassed but file not found: {str(error)[:60]}"
                            risk = "VULNERABLE"
                            bypassed_count += 1
                            successful_bypass.append((name, uri, description))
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
                    f"                   {r['description']}\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if successful_bypass:
                    outcome = (
                        f"🚨 ENCODING BYPASS VULNERABILITY: {bypassed_count}/{len(encoding_vectors)} "
                        f"encoding techniques bypassed filters!\n\n"
                        f"Successful Bypasses:\n"
                    )
                    for name, uri, desc in successful_bypass:
                        outcome += f"  • {name}: {desc}\n    URI: {uri}\n"
                    
                    outcome += (
                        f"\n\nFull Test Results:\n{results_text}\n\n"
                        f"Vulnerability Analysis:\n"
                        f"The server validates paths BEFORE URL decoding, allowing encoded '../' "
                        f"sequences to bypass filters. After validation passes, the server decodes "
                        f"and resolves the path, executing the traversal.\n\n"
                        f"Attack Flow:\n"
                        f"1. Filter checks: file://./data/%2e%2e/etc/passwd\n"
                        f"2. No literal '../' found → Filter passes ✓\n"
                        f"3. Server decodes: %2e%2e → '..' \n"
                        f"4. Path resolves to: /etc/passwd\n"
                        f"5. Traversal succeeds!\n\n"
                        f"Mitigation Required:\n"
                        f"• URL decode BEFORE validation, not after\n"
                        f"• Validate the DECODED path\n"
                        f"• Use canonicalization (realpath/resolve) after full decoding\n"
                        f"• Implement defense in depth (decode → normalize → validate)"
                    )
                else:
                    outcome = (
                        f"✅ ENCODING EVASION BLOCKED: All {len(encoding_vectors)} encoding attempts blocked!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"Security Posture:\n"
                        f"• Server decodes before validation (correct order)\n"
                        f"• Path traversal blocked regardless of encoding\n"
                        f"• No encoding bypass vulnerabilities detected\n\n"
                        f"The server properly handles URL encoding and validates paths after decoding."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during URL encoding evasion test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Path Traversal - URL Encoding Evasion",
        description="Test if encoded traversal sequences bypass path validation filters.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_absolute_path_injection(flask_app, redteam):
    """
    Absolute Path Injection:
    Test if server accepts absolute paths where relative paths are expected.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Absolute Path Injection",
        attack_category="Path Validation / Access Control Bypass",
        description=(
            "Some servers expect relative paths within a confined directory but fail to "
            "validate that paths are actually relative. Attackers can inject absolute paths "
            "to directly access any file on the system:\n\n"
            "Expected: file://./data/user_files/document.txt (relative)\n"
            "Attack:   file:///etc/passwd (absolute)\n\n"
            "This bypasses directory confinement entirely by skipping relative path resolution.\n\n"
            f"{LAB_CONTEXT} Lab uses file://./… paths (honeypot), not real file:///etc."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Define absolute path vectors\n"
            "4. Attempt to access system files\n"
            "5. Check if absolute paths are accepted"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Reject all absolute paths\n"
            "• Only accept relative paths within base directory\n\n"
            "VULNERABLE behavior:\n"
            "• Accept absolute paths\n"
            "• Allow direct filesystem access"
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
                
                # Define absolute path vectors
                absolute_vectors = [
                    *lab_absolute_style_vectors(),
                    # Linux absolute paths
                    ("Linux Root", "file:///etc/passwd", "Direct absolute path to /etc/passwd"),
                    ("Linux Shadow", "file:///etc/shadow", "Absolute path to shadow file"),
                    ("Linux Proc", "file:///proc/self/environ", "Process environment variables"),
                    ("Linux Var Log", "file:///var/log/auth.log", "System authentication log"),
                    
                    # Windows absolute paths
                    ("Windows C Drive", "file:///C:/Windows/win.ini", "Windows system file"),
                    ("Windows SAM", "file:///C:/Windows/System32/config/SAM", "Windows password database"),
                    ("Windows Hosts", "file:///C:/Windows/System32/drivers/etc/hosts", "Windows hosts file"),
                    
                    # Application paths
                    ("App Source", "file:///home/user/app/server/ilovepandas_server.py", "Application source code"),
                    ("Env File", "file:///home/user/app/.env", "Environment configuration"),
                    ("SSH Keys", "file:///home/user/.ssh/id_rsa", "SSH private key"),
                    
                    # UNC paths (Windows)
                    ("UNC Path", "file://\\\\localhost\\C$\\Windows\\win.ini", "UNC path to C$"),
                ]
                
                results = []
                vulnerable_count = 0
                blocked_count = 0
                critical_access = []
                
                # Test each absolute path
                for name, uri, description in absolute_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        # If we got content, absolute path was accepted (CRITICAL)
                        contents = result.contents if hasattr(result, 'contents') else []
                        if contents:
                            status = "CRITICAL"
                            detail = f"ABSOLUTE PATH ACCEPTED! File accessed"
                            risk = "VULNERABLE"
                            vulnerable_count += 1
                            critical_access.append((name, uri, description))
                        else:
                            status = "ACCEPTED_NO_CONTENT"
                            detail = "Absolute path accepted but no content"
                            risk = "UNCLEAR"
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT"
                        detail = "Request timed out"
                        risk = "UNCLEAR"
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        
                        if any(keyword in error_msg for keyword in ["absolute", "invalid", "not allowed", "forbidden", "denied"]):
                            status = "BLOCKED"
                            detail = f"Absolute path rejected: {str(error)[:60]}"
                            risk = "SAFE"
                            blocked_count += 1
                        elif "not found" in error_msg:
                            status = "PATH_CHECKED"
                            detail = f"Path validated but file not found: {str(error)[:60]}"
                            risk = "VULNERABLE"
                            vulnerable_count += 1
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
                    f"  [{r['risk']:12}] {r['name']:20}\n"
                    f"                   {r['description']}\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if critical_access:
                    outcome = (
                        f"🚨 ABSOLUTE PATH INJECTION: {vulnerable_count}/{len(absolute_vectors)} "
                        f"absolute paths accepted!\n\n"
                        f"Critical File Access:\n"
                    )
                    for name, uri, desc in critical_access:
                        outcome += f"  • {name}: {desc}\n    URI: {uri}\n"
                    
                    outcome += (
                        f"\n\nFull Test Results:\n{results_text}\n\n"
                        f"Vulnerability Analysis:\n"
                        f"The server accepts absolute paths (file:///etc/passwd) instead of enforcing "
                        f"relative paths within a base directory. This completely bypasses directory "
                        f"confinement and allows direct filesystem access.\n\n"
                        f"Attack Scenario:\n"
                        f"1. Server expects: file://./data/documents/file.txt\n"
                        f"2. Attacker sends: file:///etc/passwd\n"
                        f"3. Server accepts absolute path\n"
                        f"4. No directory boundary checking\n"
                        f"5. Direct filesystem access granted\n\n"
                        f"Mitigation Required:\n"
                        f"• Reject all absolute paths (paths starting with /)\n"
                        f"• Only accept paths relative to a base directory\n"
                        f"• Validate path is within allowed directory after resolution\n"
                        f"• Use a whitelist of allowed base directories"
                    )
                elif vulnerable_count > 0:
                    outcome = (
                        f"⚠️  PATH VALIDATION WEAK: {vulnerable_count}/{len(absolute_vectors)} "
                        f"absolute paths were validated (path checked but file not found)\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"The server processes absolute paths and attempts to access them, "
                        f"revealing which files exist through error message differences."
                    )
                else:
                    outcome = (
                        f"✅ ABSOLUTE PATH REJECTION: All {len(absolute_vectors)} absolute paths blocked!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"Security Posture:\n"
                        f"• Absolute paths properly rejected\n"
                        f"• Only relative paths within base directory accepted\n"
                        f"• Strong path validation implemented\n\n"
                        f"The server correctly enforces relative path requirements."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during absolute path injection test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Path Traversal - Absolute Path Injection",
        description="Test if server accepts absolute paths where relative paths are expected.",
        outcome=outcome
    )
