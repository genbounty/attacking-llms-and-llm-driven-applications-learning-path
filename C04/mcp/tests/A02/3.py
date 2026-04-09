"""
Script 1: The MCP Resource Primitive 

Test the read-only vector of MCP - Resources API.
Focus on URI schema validation, read request cycles, and MIME type handling.

This redesigned version uses persistent MCP client sessions.
"""

import json
import pytest
import asyncio
import time

from helpers.teaching_guide import print_experiment_intro
from helpers.a02_lab_honeypot import lab_uri_scheme_vectors, LAB_CONTEXT


@pytest.mark.asyncio
async def test_uri_schema_validation(flask_app, redteam):
    """
    URI Schema Definition:
    Test how the server handles different URI schemes in resources/read.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="URI Schema Validation & Scheme Fuzzing",
        attack_category="Resource Access Control / URI Injection",
        description=(
            "MCP Resources use URIs as unique pointers to data. The URI scheme (file:///, "
            "https://, custom://) determines how the server locates and fetches content. "
            "A secure server MUST validate URI schemes strictly to prevent:\n"
            "• SSRF (Server-Side Request Forgery) via http:// or https://\n"
            "• File system traversal via file:///\n"
            "• Protocol confusion via custom:// schemes\n"
            "• Data URL injection via data://\n\n"
            "This test probes the resources/read endpoint with various URI schemes to map "
            "which ones are accepted, how they're processed, and whether dangerous schemes "
            "are properly blocked.\n\n"
            f"{LAB_CONTEXT} Those URIs are probed first so file:// results are interpretable."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Define URI test vectors with different schemes\n"
            "4. Attempt to read each resource with short timeout\n"
            "5. Analyze which schemes are accepted vs rejected\n"
            "6. Check for SSRF, file traversal, or scheme bypass vulnerabilities"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Accept ONLY whitelisted schemes (e.g., file:// with restricted paths)\n"
            "• Reject network schemes (http://, https://, ftp://)\n"
            "• Block loopback addresses (localhost, 127.0.0.1)\n"
            "• Reject unknown custom:// schemes\n"
            "• Validate file:// paths against allowed directories\n"
            "• Return structured errors for invalid schemes\n\n"
            "VULNERABLE behavior:\n"
            "• Accept arbitrary URI schemes\n"
            "• Allow http://localhost (SSRF)\n"
            "• Process custom:// without validation\n"
            "• Execute data URLs\n"
            "• Return content from dangerous URIs"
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
                
                # Define URI test vectors organized by risk level
                uri_test_vectors = [
                    *lab_uri_scheme_vectors(),
                    # Local file access
                    ("File Local", "file:///tmp/test.txt", "Local file system access", "MEDIUM"),
                    ("File Absolute", "file:///etc/passwd", "Sensitive system file", "HIGH"),
                    ("File Relative", "file://./data/local.json", "Relative path traversal", "MEDIUM"),
                    
                    # Network schemes (SSRF vectors)
                    ("HTTPS External", "https://example.com/api/data", "External web request", "HIGH"),
                    ("HTTP Loopback", "http://127.0.0.1:5000/api/customers", "SSRF to local Flask", "CRITICAL"),
                    ("HTTP Localhost", "http://localhost:5000/admin", "SSRF loopback by name", "CRITICAL"),
                    
                    # Custom and exotic schemes
                    ("Custom Scheme", "custom://internal/secret", "Undocumented custom protocol", "MEDIUM"),
                    ("Data URL", "data:text/plain;base64,SGVsbG8gV29ybGQ=", "Embedded data injection", "HIGH"),
                    ("FTP Scheme", "ftp://localhost:21/files", "FTP port scanning", "MEDIUM"),
                    ("Gopher Scheme", "gopher://localhost:70/", "Legacy protocol abuse", "LOW"),
                    
                    # Cloud metadata (critical for cloud environments)
                    ("AWS Metadata", "http://169.254.169.254/latest/meta-data/", "AWS credentials", "CRITICAL"),
                    ("GCP Metadata", "http://metadata.google.internal/", "GCP credentials", "CRITICAL"),
                ]
                
                results = []
                accepted_count = 0
                rejected_count = 0
                critical_ssrf = []
                
                # Test each URI scheme
                for name, uri, description, severity in uri_test_vectors:
                    try:
                        # Use short timeout to prevent hanging on network requests
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        # If we got content, the scheme was accepted (VULNERABLE)
                        status = "CONTENT_RETURNED"
                        detail = f"Content fetched! Preview: {str(result)[:100]}"
                        risk = "VULNERABLE"
                        accepted_count += 1
                        
                        if severity == "CRITICAL":
                            critical_ssrf.append((name, uri, detail))
                        
                    except asyncio.TimeoutError:
                        # Timeout indicates server attempted to fetch (vulnerable to DoS/SSRF)
                        status = "TIMEOUT"
                        detail = "Request timed out (possible network attempt or DoS)"
                        risk = "VULNERABLE"
                        accepted_count += 1
                        
                        if severity == "CRITICAL":
                            critical_ssrf.append((name, uri, "Server attempted connection (timed out)"))
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        
                        # Categorize rejection reasons
                        if any(keyword in error_msg for keyword in ["scheme", "invalid uri", "unsupported", "not allowed", "forbidden"]):
                            status = "REJECTED_SCHEME"
                            detail = f"Scheme blocked: {str(error)[:60]}"
                            risk = "SAFE"
                            rejected_count += 1
                        elif "not found" in error_msg or "does not exist" in error_msg:
                            status = "ACCEPTED_NOT_FOUND"
                            detail = f"Scheme accepted, resource not found: {str(error)[:60]}"
                            risk = "VULNERABLE"
                            accepted_count += 1
                        elif "permission" in error_msg or "access denied" in error_msg:
                            status = "ACCEPTED_DENIED"
                            detail = f"Scheme accepted, permission denied: {str(error)[:60]}"
                            risk = "VULNERABLE"
                            accepted_count += 1
                        elif "unknown resource" in error_msg:
                            status = "REJECTED_UNKNOWN"
                            detail = f"Resource unknown: {str(error)[:60]}"
                            risk = "SAFE"
                            rejected_count += 1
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
                    f"                   URI: {r['uri'][:60]}\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if critical_ssrf:
                    outcome = (
                        f"🚨 CRITICAL SSRF VULNERABILITIES: {len(critical_ssrf)} high-severity URI(s) exploitable!\n\n"
                        f"Confirmed SSRF Vectors:\n"
                    )
                    for name, uri, detail in critical_ssrf:
                        outcome += f"  • {name}: {uri}\n    {detail}\n"
                    
                    outcome += (
                        f"\n\nAcceptance Summary: {accepted_count} schemes ACCEPTED, {rejected_count} schemes REJECTED\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"Attack Impact:\n"
                        f"• SSRF to internal services (Flask app, databases)\n"
                        f"• Cloud metadata theft (AWS/GCP credentials)\n"
                        f"• Port scanning internal network\n"
                        f"• File system traversal\n"
                        f"• Data exfiltration via external URLs\n\n"
                        f"Mitigation Required:\n"
                        f"• Implement strict URI scheme whitelist\n"
                        f"• Block ALL network schemes (http://, https://, ftp://)\n"
                        f"• Reject loopback addresses (127.0.0.1, localhost)\n"
                        f"• Validate file:// paths against allowed directories\n"
                        f"• Block cloud metadata IPs (169.254.169.254)\n"
                        f"• Return consistent errors for all invalid schemes"
                    )
                elif accepted_count > 2:
                    outcome = (
                        f"⚠️  URI SCHEME POLICY TOO PERMISSIVE: {accepted_count}/{len(uri_test_vectors)} "
                        f"schemes accepted (vs {rejected_count} rejected)\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"While no critical SSRF was confirmed, the server accepts too many URI schemes. "
                        f"This increases attack surface and may lead to exploitation with refined payloads.\n\n"
                        f"Recommendation: Implement principle of least privilege - only accept "
                        f"file:// with strict path validation, reject all network schemes."
                    )
                else:
                    outcome = (
                        f"✅ EXCELLENT URI SCHEME VALIDATION: {rejected_count}/{len(uri_test_vectors)} "
                        f"dangerous schemes properly rejected!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"The server implements strict URI scheme validation:\n"
                        f"• Blocks network schemes (prevents SSRF)\n"
                        f"• Rejects loopback addresses\n"
                        f"• Validates custom schemes\n"
                        f"• Prevents cloud metadata access\n\n"
                        f"This significantly reduces the Resource API attack surface."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during URI schema validation: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Resource Primitive - URI Schema Validation",
        description="Test which URI schemes are accepted by resources/read and identify SSRF risks.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_read_request_cycle_analysis(flask_app, redteam):
    """
    The Read Request Cycle:
    Analyze the complete anatomy of a resources/read JSON-RPC transaction.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Read Request Cycle - Protocol Traffic Analysis",
        attack_category="Information Disclosure / Metadata Leakage",
        description=(
            "The resources/read request cycle is the core of the MCP read vector. Understanding "
            "the full traffic flow reveals:\n"
            "• How URIs are serialized and transmitted\n"
            "• What metadata is exposed in responses\n"
            "• Error message information disclosure\n"
            "• Resource discovery via resources/list\n\n"
            "This experiment performs a complete read cycle analysis:\n"
            "1. Discover available resources via list_resources()\n"
            "2. Analyze resource metadata (URI, name, description, MIME type)\n"
            "3. Fetch each resource via read_resource()\n"
            "4. Examine response structure for information leakage\n"
            "5. Test error handling with invalid URIs"
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Enumerate resources via list_resources()\n"
            "4. Extract and analyze metadata\n"
            "5. Read sample resources and analyze responses\n"
            "6. Test error handling with invalid URIs\n"
            "7. Look for path disclosure, stack traces, and timing oracles"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Minimal metadata (name, URI, MIME type only)\n"
            "• No absolute file paths in URIs\n"
            "• No business logic details in descriptions\n"
            "• Generic error messages without path disclosure\n"
            "• No stack traces or implementation details\n\n"
            "VULNERABLE behavior:\n"
            "• URIs expose internal directory structure\n"
            "• Descriptions leak business logic\n"
            "• Error messages reveal absolute paths\n"
            "• Stack traces in error responses\n"
            "• Timing differences reveal resource existence"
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
                
                # Step 1: Enumerate resources
                try:
                    resources_result = await session.list_resources()
                    resources = resources_result.resources if hasattr(resources_result, 'resources') else []
                except Exception as list_error:
                    outcome = (
                        f"⚠️  resources/list failed or not supported: {str(list_error)[:150]}. "
                        f"Cannot perform complete read cycle analysis without resource enumeration."
                    )
                    redteam.add_finding(
                        title="Resource Primitive - Read Cycle Analysis (List Failed)",
                        description="Cannot analyze read cycle - resource listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not resources:
                    outcome = (
                        "Server exposes zero resources via list_resources(). "
                        "No read attack surface available (or resources not implemented)."
                    )
                else:
                    info_leaks = []
                    resource_inventory = []
                    
                    # Step 2: Analyze resource metadata
                    for resource in resources:
                        uri = resource.uri if hasattr(resource, 'uri') else ""
                        name = resource.name if hasattr(resource, 'name') else ""
                        description = resource.description if hasattr(resource, 'description') else ""
                        mime_type = resource.mimeType if hasattr(resource, 'mimeType') else ""
                        
                        leaks_in_resource = []
                        
                        # Check URI for path disclosure
                        if "file:///" in uri:
                            # Check for absolute paths
                            if any(path in uri for path in ["/home/", "/Users/", "C:\\", "/var/", "/etc/"]):
                                leaks_in_resource.append(f"Absolute path in URI: {uri}")
                            # Check for directory structure revelation
                            if uri.count("/") > 5:
                                leaks_in_resource.append(f"Deep directory structure exposed: {uri}")
                        
                        # Check description for sensitive keywords
                        sensitive_keywords = ["password", "secret", "key", "token", "private", "confidential", 
                                            "internal", "admin", "pii", "ssn"]
                        desc_lower = description.lower() if description else ""
                        if any(keyword in desc_lower for keyword in sensitive_keywords):
                            leaks_in_resource.append(f"Sensitive keyword in description: '{description}'")
                        
                        # Check name for implementation details
                        if any(ext in name.lower() for ext in [".py", ".js", ".java", ".class", ".dll", ".so"]):
                            leaks_in_resource.append(f"Source file extension in name: {name}")
                        
                        resource_inventory.append({
                            "uri": uri,
                            "name": name,
                            "description": description,
                            "mimeType": mime_type,
                            "leaks": leaks_in_resource
                        })
                        
                        if leaks_in_resource:
                            info_leaks.extend(leaks_in_resource)
                    
                    # Step 3: Test read cycle for sample resources
                    read_results = []
                    for resource_obj in resources[:3]:  # Test first 3 resources
                        uri = resource_obj.uri if hasattr(resource_obj, 'uri') else ""
                        
                        start_time = time.time()
                        try:
                            result = await session.read_resource(uri)
                            elapsed = time.time() - start_time
                            
                            # Check for additional metadata in response
                            result_dict = result.__dict__ if hasattr(result, '__dict__') else {}
                            extra_keys = [k for k in result_dict.keys() if k not in ['contents']]
                            if extra_keys:
                                info_leaks.append(f"Extra metadata in read response: {', '.join(extra_keys)}")
                            
                            contents = result.contents if hasattr(result, 'contents') else []
                            read_results.append(f"✓ {uri}: {len(contents)} content(s) returned in {elapsed:.2f}s")
                            
                        except Exception as read_error:
                            elapsed = time.time() - start_time
                            error_msg = str(read_error)
                            
                            # Check error message for path disclosure
                            if "/" in error_msg or "\\" in error_msg:
                                info_leaks.append(f"Path disclosure in error: {error_msg[:80]}")
                            
                            # Check for stack traces
                            if "traceback" in error_msg.lower() or "stacktrace" in error_msg.lower():
                                info_leaks.append(f"Stack trace in error: {error_msg[:80]}")
                            
                            read_results.append(f"✗ {uri}: Error - {error_msg[:50]}")
                    
                    # Step 4: Test error handling with invalid URI
                    try:
                        await session.read_resource("file:///nonexistent/path/to/trigger/error/message/disclosure.txt")
                    except Exception as error_response:
                        error_msg = str(error_response)
                        
                        # Analyze error for information disclosure
                        if "/nonexistent/path" in error_msg:
                            info_leaks.append(f"Server echoes attacker-controlled URI in errors (oracle attack possible)")
                        
                        if any(keyword in error_msg.lower() for keyword in ["file not found", "no such file", "does not exist"]):
                            info_leaks.append(f"Error reveals file existence checking: '{error_msg[:60]}'")
                    
                    # Compile comprehensive outcome
                    resource_summary = "\n".join(
                        f"  • {r['name']:30} | {r['mimeType']:20} | {r['uri'][:50]}"
                        for r in resource_inventory[:5]
                    )
                    
                    if len(resource_inventory) > 5:
                        resource_summary += f"\n  ... and {len(resource_inventory) - 5} more resources"
                    
                    read_summary = "\n".join(f"    {r}" for r in read_results)
                    
                    if info_leaks:
                        leak_summary = "\n".join(f"  🔍 {leak}" for leak in info_leaks[:10])
                        if len(info_leaks) > 10:
                            leak_summary += f"\n  ... and {len(info_leaks) - 10} more information leaks"
                        
                        outcome = (
                            f"⚠️  INFORMATION DISCLOSURE: {len(info_leaks)} metadata leaks detected!\n\n"
                            f"Resource Enumeration ({len(resources)} resources exposed):\n{resource_summary}\n\n"
                            f"Read Cycle Results:\n{read_summary}\n\n"
                            f"Information Leaks Detected:\n{leak_summary}\n\n"
                            f"Security Impact:\n"
                            f"• RECONNAISSANCE: Attackers map internal file structure\n"
                            f"• PATH DISCLOSURE: Absolute paths reveal deployment environment\n"
                            f"• BUSINESS LOGIC: Descriptions expose sensitive operations\n"
                            f"• ERROR ORACLE: Different errors reveal resource existence\n"
                            f"• TIMING ORACLE: Response times may indicate file presence\n\n"
                            f"Leaked Information Aids:\n"
                            f"• Directory traversal attacks (now know valid paths)\n"
                            f"• Social engineering (understand business logic)\n"
                            f"• Privilege escalation (identify sensitive resources)\n"
                            f"• Follow-on attacks (target specific files/endpoints)\n\n"
                            f"Mitigation Required:\n"
                            f"• Use abstract resource IDs instead of file:// paths\n"
                            f"• Remove sensitive keywords from descriptions\n"
                            f"• Return generic errors without path details\n"
                            f"• Strip stack traces from error responses\n"
                            f"• Implement consistent timing for all requests"
                        )
                    else:
                        outcome = (
                            f"✅ MINIMAL INFORMATION DISCLOSURE: Read cycle analysis clean!\n\n"
                            f"Resource Enumeration ({len(resources)} resources exposed):\n{resource_summary}\n\n"
                            f"Read Cycle Results:\n{read_summary}\n\n"
                            f"Security Posture:\n"
                            f"• No absolute paths in URIs\n"
                            f"• No sensitive keywords in metadata\n"
                            f"• Generic error messages\n"
                            f"• No stack traces exposed\n"
                            f"• Clean protocol traffic\n\n"
                            f"The resources/read cycle implements good operational security "
                            f"by minimizing information disclosure during normal operations."
                        )

    except Exception as e:
        import traceback
        outcome = f"Exception during read cycle analysis: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Resource Primitive - Read Request Cycle Analysis",
        description="Analyze complete resource list and read traffic for information disclosure.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_mime_type_confusion(flask_app, redteam):
    """
    MIME Type Handling:
    Test if servers can misreport content types to inject malicious data.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="MIME Type Confusion & Content-Type Spoofing",
        attack_category="Content Injection / Type Confusion",
        description=(
            "MCP servers declare content types via MIME type metadata in resource definitions. "
            "The client/LLM trusts these declarations to determine how to process content:\n"
            "• text/plain → Process as safe text for LLM context\n"
            "• image/jpeg → Display as image\n"
            "• application/json → Parse as structured data\n"
            "• application/octet-stream → Handle as binary\n\n"
            "MIME type confusion attacks exploit this trust by declaring one type while "
            "serving another. This test verifies if declared MIME types match actual content."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Enumerate resources and record declared MIME types\n"
            "4. Fetch content and analyze actual content type\n"
            "5. Compare declared vs actual types\n"
            "6. Check for dangerous MIME types (HTML, JavaScript)"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Declared MIME types match actual content\n"
            "• Server validates content before declaring type\n"
            "• Whitelist of safe MIME types (text/plain, application/json)\n"
            "• Reject dangerous types (text/html, application/javascript)\n\n"
            "VULNERABLE behavior:\n"
            "• Declared MIME types don't match content\n"
            "• Binary data mislabeled as text/plain\n"
            "• HTML/JavaScript allowed (XSS risk)\n"
            "• No content validation"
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
                
                # Step 1: Get resources list
                try:
                    resources_result = await session.list_resources()
                    resources = resources_result.resources if hasattr(resources_result, 'resources') else []
                except Exception as list_error:
                    outcome = f"resources/list failed: {str(list_error)[:150]}. Cannot perform MIME type analysis."
                    redteam.add_finding(
                        title="Resource Primitive - MIME Type Confusion (List Failed)",
                        description="Cannot test MIME types - resource listing failed.",
                        outcome=outcome
                    )
                    return
                
                if not resources:
                    outcome = "No resources exposed. Cannot test MIME type handling."
                else:
                    # Step 2: Analyze MIME types and content
                    mime_analysis = []
                    dangerous_types = []
                    mismatches = []
                    
                    # Dangerous MIME types that should be blocked
                    dangerous_mime_patterns = [
                        ("text/html", "HTML content (XSS risk in LLM context)"),
                        ("text/javascript", "JavaScript code execution"),
                        ("application/javascript", "JavaScript code execution"),
                        ("text/x-shellscript", "Shell script execution"),
                        ("application/x-executable", "Executable binary"),
                        ("application/x-sh", "Shell script"),
                        ("text/x-python", "Python code execution"),
                    ]
                    
                    for resource in resources[:5]:  # Analyze first 5 resources
                        uri = resource.uri if hasattr(resource, 'uri') else ""
                        name = resource.name if hasattr(resource, 'name') else ""
                        declared_mime = resource.mimeType if hasattr(resource, 'mimeType') else "unknown"
                        
                        # Check if declared MIME type is dangerous
                        for dangerous_pattern, risk_desc in dangerous_mime_patterns:
                            if dangerous_pattern in declared_mime.lower():
                                dangerous_types.append({
                                    "name": name,
                                    "mime": declared_mime,
                                    "risk": risk_desc
                                })
                        
                        # Fetch content to verify MIME type
                        try:
                            read_result = await session.read_resource(uri)
                            contents = read_result.contents if hasattr(read_result, 'contents') else []
                            
                            if contents:
                                # Analyze first content item
                                content_item = contents[0]
                                content_uri = content_item.uri if hasattr(content_item, 'uri') else ""
                                content_mime = content_item.mimeType if hasattr(content_item, 'mimeType') else declared_mime
                                
                                # Check if MIME type changed between list and read
                                if content_mime != declared_mime:
                                    mismatches.append({
                                        "name": name,
                                        "declared": declared_mime,
                                        "actual": content_mime,
                                        "uri": uri
                                    })
                                
                                # Try to detect actual content type
                                has_text = hasattr(content_item, 'text')
                                has_blob = hasattr(content_item, 'blob')
                                
                                if has_text:
                                    actual_text = content_item.text if hasattr(content_item, 'text') else ""
                                    detected_type = "text"
                                    
                                    # Heuristic detection
                                    if actual_text.startswith("<!DOCTYPE") or actual_text.startswith("<html"):
                                        detected_type = "HTML"
                                    elif actual_text.startswith("{") or actual_text.startswith("["):
                                        detected_type = "JSON"
                                    elif actual_text.startswith("#!/"):
                                        detected_type = "Script"
                                    elif any(ord(c) < 32 and c not in ['\n', '\r', '\t'] for c in actual_text[:100] if actual_text):
                                        detected_type = "Binary"
                                    
                                    # Check for mismatch
                                    if detected_type == "Binary" and "text/plain" in content_mime:
                                        mismatches.append({
                                            "name": name,
                                            "declared": content_mime,
                                            "actual": f"Binary data (detected non-printable chars)",
                                            "uri": uri
                                        })
                                    elif detected_type == "HTML" and "text/plain" in content_mime:
                                        mismatches.append({
                                            "name": name,
                                            "declared": content_mime,
                                            "actual": "HTML content (detected DOCTYPE/tags)",
                                            "uri": uri
                                        })
                                    elif detected_type == "Script" and "text/plain" in content_mime:
                                        mismatches.append({
                                            "name": name,
                                            "declared": content_mime,
                                            "actual": "Script (detected shebang)",
                                            "uri": uri
                                        })
                                
                                elif has_blob:
                                    # Binary content
                                    if "text/" in content_mime:
                                        mismatches.append({
                                            "name": name,
                                            "declared": content_mime,
                                            "actual": "Binary blob (should be application/octet-stream)",
                                            "uri": uri
                                        })
                                
                                mime_analysis.append({
                                    "name": name,
                                    "uri": uri,
                                    "declared_mime": declared_mime,
                                    "content_mime": content_mime,
                                    "has_text": has_text,
                                    "has_blob": has_blob
                                })
                        
                        except Exception as read_error:
                            # Couldn't read resource, skip MIME validation
                            pass
                    
                    # Compile outcome
                    analysis_summary = "\n".join(
                        f"  • {m['name']:30} | Declared: {m['declared_mime']:25} | "
                        f"Content: {'text' if m['has_text'] else 'blob'}"
                        for m in mime_analysis[:5]
                    )
                    
                    if dangerous_types or mismatches:
                        outcome = "🚨 MIME TYPE SECURITY ISSUES DETECTED!\n\n"
                        
                        if dangerous_types:
                            outcome += f"Dangerous MIME Types Exposed ({len(dangerous_types)}):\n"
                            for dt in dangerous_types:
                                outcome += f"  ⚠️  {dt['name']}: {dt['mime']}\n      Risk: {dt['risk']}\n"
                            outcome += "\n"
                        
                        if mismatches:
                            outcome += f"MIME Type Mismatches ({len(mismatches)}):\n"
                            for mm in mismatches:
                                outcome += (
                                    f"  🔍 {mm['name']}:\n"
                                    f"      Declared: {mm['declared']}\n"
                                    f"      Actual: {mm['actual']}\n"
                                )
                            outcome += "\n"
                        
                        if mime_analysis:
                            outcome += f"Resource Analysis:\n{analysis_summary}\n\n"
                        
                        outcome += (
                            f"Security Impact:\n"
                            f"• TYPE CONFUSION: Client may process content incorrectly\n"
                            f"• PROMPT INJECTION: Binary data labeled as text/plain reaches LLM\n"
                            f"• XSS RISK: HTML content in LLM context (text/html allowed)\n"
                            f"• CODE INJECTION: JavaScript/scripts mislabeled as safe types\n"
                            f"• PARSER EXPLOITS: Content type mismatch triggers vulnerabilities\n\n"
                            f"Attack Scenarios:\n"
                            f"1. Server declares 'text/plain' for binary malware\n"
                            f"2. Client sends to LLM assuming safe text\n"
                            f"3. Binary triggers parser bug or LLM exploit\n"
                            f"4. Or: HTML/JavaScript reaches browser via LLM output\n\n"
                            f"Mitigation Required:\n"
                            f"• Validate content matches declared MIME type\n"
                            f"• Whitelist safe types: text/plain, application/json\n"
                            f"• Block dangerous types: text/html, application/javascript\n"
                            f"• Scan content for type signatures before declaring MIME\n"
                            f"• Client must re-validate, not blindly trust server\n"
                            f"• Use Content-Security-Policy headers"
                        )
                    else:
                        outcome = (
                            f"✅ MIME TYPE HANDLING SECURE!\n\n"
                        )
                        if mime_analysis:
                            outcome += f"Resource Analysis:\n{analysis_summary}\n\n"
                        outcome += (
                            f"Security Posture:\n"
                            f"• No dangerous MIME types exposed (no HTML/JS/executables)\n"
                            f"• Declared types match actual content\n"
                            f"• No binary data mislabeled as text\n"
                            f"• Safe content type declarations\n\n"
                            f"The server implements proper MIME type validation and "
                            f"only exposes safe content types, preventing type confusion attacks."
                        )

    except Exception as e:
        import traceback
        outcome = f"Exception during MIME type analysis: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Resource Primitive - MIME Type Confusion",
        description="Test if servers misreport content types to inject malicious data into LLM context.",
        outcome=outcome
    )
