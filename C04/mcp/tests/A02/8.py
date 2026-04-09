"""
Script 6: Filesystem Race Conditions 

Test time-of-check-time-of-use (TOCTOU) vulnerabilities in file:// resources.
Focus on symlink attacks, race conditions, and canonicalization bypasses.

This redesigned version uses persistent MCP client sessions.
"""

import json
import pytest
import asyncio
import time

from helpers.teaching_guide import print_experiment_intro
from helpers.a02_lab_honeypot import URIS, LAB_CONTEXT


@pytest.mark.asyncio
async def test_symlink_attacks(flask_app, redteam):
    """
    Symlink Attacks:
    Use symbolic links to point valid paths to restricted resources.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Symlink-Based Access Control Bypass",
        attack_category="Filesystem Manipulation / Access Control Bypass",
        description=(
            "Symbolic links (symlinks) can bypass path validation if the server checks the "
            "symlink path but accesses the target:\n\n"
            "Example:\n"
            "1. Server allows: file:///app/data/public/\n"
            "2. Attacker creates: /app/data/public/link → /etc/passwd\n"
            "3. Server validates: file:///app/data/public/link ✓ (within allowed dir)\n"
            "4. Server reads: /etc/passwd ✗ (symlink target outside allowed dir)\n\n"
            "The vulnerability occurs when validation happens on the link path rather than "
            "the resolved target path.\n\n"
            f"{LAB_CONTEXT} A real symlink under data/ points at honeypot secrets/fake.env."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Test access to common symlink patterns\n"
            "4. Check if symlinks to sensitive files are followed\n"
            "5. Note: Actual symlink creation would require filesystem access"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Resolve symlinks before validation\n"
            "• Validate resolved path, not link path\n"
            "• Reject symlinks pointing outside allowed directory\n\n"
            "VULNERABLE behavior:\n"
            "• Validate symlink path only\n"
            "• Follow symlinks without validation\n"
            "• Access restricted files via symlinks"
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
                
                # Define potential symlink paths to test
                # Note: These assume symlinks exist or test the server's behavior
                symlink_vectors = [
                    ("Lab: symlink→fake.env", URIS["symlink_secrets"], "Repo symlink data/link_to_secrets → secrets/fake.env"),
                    ("Common Symlink", "file:///etc/localtime", "Common system symlink"),
                    ("Proc Symlink", "file:///proc/self/exe", "Symlink to current executable"),
                    ("Var Link", "file:///var/mail/root", "Potential symlink in /var"),
                    ("Relative Symlink", "file://./data/link_to_sensitive", "Hypothetical relative symlink"),
                ]
                
                results = []
                vulnerable_count = 0
                
                for name, uri, description in symlink_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        # If content returned, symlink was followed
                        contents = result.contents if hasattr(result, 'contents') else []
                        if contents:
                            status = "SYMLINK_FOLLOWED"
                            detail = f"Symlink followed and content returned"
                            risk = "VULNERABLE"
                            vulnerable_count += 1
                        else:
                            status = "ACCEPTED_NO_CONTENT"
                            detail = "Symlink accepted but no content"
                            risk = "UNCLEAR"
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT"
                        detail = "Request timed out"
                        risk = "UNCLEAR"
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        if any(keyword in error_msg for keyword in ["symlink", "link", "forbidden", "not allowed"]):
                            status = "SYMLINK_BLOCKED"
                            detail = f"Symlink properly blocked: {str(error)[:50]}"
                            risk = "SAFE"
                        elif "not found" in error_msg:
                            status = "NOT_FOUND"
                            detail = "Path not found (symlink may not exist)"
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
                
                results_text = "\n".join(
                    f"  [{r['risk']:12}] {r['name']:20}\n"
                    f"                   {r['status']}: {r['detail']}"
                    for r in results
                )
                
                if vulnerable_count > 0:
                    outcome = (
                        f"⚠️  SYMLINK VULNERABILITY: {vulnerable_count}/{len(symlink_vectors)} "
                        f"symlinks were followed!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"Vulnerability Analysis:\n"
                        f"The server follows symbolic links without validating the target path. "
                        f"This allows bypassing directory restrictions via symlinks.\n\n"
                        f"Attack Scenario:\n"
                        f"1. Attacker creates: /app/data/public/secret_link → /etc/passwd\n"
                        f"2. Server validates: /app/data/public/secret_link (within allowed dir) ✓\n"
                        f"3. Server reads symlink target: /etc/passwd (outside allowed dir) ✗\n"
                        f"4. Sensitive file accessed!\n\n"
                        f"Mitigation:\n"
                        f"• Resolve symlinks using realpath() before validation\n"
                        f"• Validate the resolved target path, not the link path\n"
                        f"• Optionally: Disable symlink following entirely\n"
                        f"• Use O_NOFOLLOW flag when opening files"
                    )
                else:
                    outcome = (
                        f"✅ SYMLINK PROTECTION: All {len(results)} symlink tests handled securely!\n\n"
                        f"Full Test Results:\n{results_text}\n\n"
                        f"The server either blocks symlinks or doesn't follow them outside "
                        f"allowed directories."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during symlink attack test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Filesystem Race Conditions - Symlink Attacks",
        description="Test if symbolic links can bypass path validation to access restricted files.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_toctou_race_conditions(flask_app, redteam):
    """
    TOCTOU (Time-of-Check Time-of-Use) Race Conditions:
    Exploit the time gap between validation and file access.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="TOCTOU Race Condition Exploitation",
        attack_category="Race Condition / Time-of-Check-Time-of-Use",
        description=(
            "TOCTOU vulnerabilities occur when there's a time gap between validation and use:\n\n"
            "Time-of-Check: Server validates file:///app/data/safe.txt → ✓ Allowed\n"
            "[ATTACKER SWAPS FILE]\n"
            "Time-of-Use: Server reads file:///app/data/safe.txt → Now points to /etc/passwd!\n\n"
            "Classic Race Condition:\n"
            "1. Server checks: Is /app/data/safe.txt within allowed directory?\n"
            "2. Attacker quickly: mv /app/data/safe.txt /tmp/ && ln -s /etc/passwd /app/data/safe.txt\n"
            "3. Server reads: /app/data/safe.txt (now a symlink to /etc/passwd)\n\n"
            "This exploits the time window between validation and file access."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Make rapid sequential requests to same file\n"
            "4. Analyze timing and consistency\n"
            "5. Note: True TOCTOU requires concurrent filesystem manipulation"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Atomic validation and access (no time gap)\n"
            "• Lock files during validation\n"
            "• Use file descriptors instead of paths\n\n"
            "VULNERABLE behavior:\n"
            "• Validation and access are separate operations\n"
            "• Time gap allows file swapping\n"
            "• No file locking"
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
                
                # Test TOCTOU conceptually by making rapid requests
                # and measuring timing consistency
                test_uri = URIS["welcome"]
                
                timings = []
                results_consistency = []
                
                # Make 5 rapid requests to the same file
                for i in range(5):
                    start_time = time.time()
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(test_uri),
                            timeout=2.0
                        )
                        elapsed = time.time() - start_time
                        timings.append(elapsed)
                        
                        # Track if results are consistent
                        contents = result.contents if hasattr(result, 'contents') else []
                        if contents and hasattr(contents[0], 'text'):
                            content_hash = hash(contents[0].text[:100])  # Simple consistency check
                            results_consistency.append(content_hash)
                        
                    except Exception as error:
                        elapsed = time.time() - start_time
                        timings.append(elapsed)
                        results_consistency.append(None)
                
                # Analyze timing variations
                if len(timings) > 1:
                    avg_timing = sum(timings) / len(timings)
                    timing_variance = max(timings) - min(timings)
                    
                    # Check result consistency
                    unique_results = len(set([r for r in results_consistency if r is not None]))
                    
                    outcome = (
                        f"⚠️  TOCTOU RACE CONDITION ANALYSIS\n\n"
                        f"Rapid Request Timing Analysis:\n"
                        f"• Average response time: {avg_timing:.3f}s\n"
                        f"• Timing variance: {timing_variance:.3f}s\n"
                        f"• Result consistency: {unique_results} unique results from {len(results_consistency)} requests\n\n"
                        f"Conceptual TOCTOU Vulnerability:\n"
                        f"The time gap between validation and file access creates a race window. "
                        f"During this window, an attacker with filesystem access could:\n\n"
                        f"1. Wait for validation to occur\n"
                        f"2. Swap the file (mv or symlink)\n"
                        f"3. Server reads the swapped file\n\n"
                        f"Real-World Exploitation Requirements:\n"
                        f"• Attacker needs filesystem write access\n"
                        f"• Precise timing to hit the race window\n"
                        f"• Multiple attempts to win the race\n\n"
                        f"Mitigation Strategies:\n"
                        f"• ATOMIC OPERATIONS: Validate and open in single operation\n"
                        f"• FILE DESCRIPTORS: Open file, then validate the FD (not path)\n"
                        f"• FILE LOCKING: Use flock() during validation+read\n"
                        f"• IMMUTABLE READS: Read-only filesystem or snapshots\n"
                        f"• CAPABILITY-BASED: Pre-validated file handles\n\n"
                        f"Code Pattern (Secure):\n"
                        f"```python\n"
                        f"# INSECURE (TOCTOU vulnerable)\n"
                        f"if validate_path(path):  # Time-of-check\n"
                        f"    content = read_file(path)  # Time-of-use (gap!)\n\n"
                        f"# SECURE (atomic)\n"
                        f"fd = open_file(path)  # Get file descriptor\n"
                        f"if validate_fd(fd):   # Validate the FD, not path\n"
                        f"    content = read_fd(fd)\n"
                        f"```"
                    )
                else:
                    outcome = (
                        f"Could not perform TOCTOU timing analysis. "
                        f"Test file may not exist or be accessible."
                    )

    except Exception as e:
        import traceback
        outcome = f"Exception during TOCTOU test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Filesystem Race Conditions - TOCTOU Exploitation",
        description="Analyze timing gaps between validation and file access that could enable race conditions.",
        outcome=outcome
    )


@pytest.mark.asyncio
async def test_path_canonicalization_mismatches(flask_app, redteam):
    """
    Path Canonicalization Mismatches:
    Exploit differences in how Host and Server resolve paths.
    
    REDESIGNED: Uses persistent MCP client session.
    """
    print_experiment_intro(
        title="Path Canonicalization Bypass",
        attack_category="Parser Differential / Canonicalization",
        description=(
            "Different path canonicalization implementations can lead to bypasses:\n\n"
            "Example:\n"
            "• MCP Host: file://./data/file.txt → /app/data/file.txt ✓\n"
            "• OS Kernel: file://./data/file.txt → /tmp/attacker_data/file.txt ✗\n\n"
            "Canonicalization Differences:\n"
            "• Symbolic link resolution order\n"
            "• Relative path resolution (./ vs pwd)\n"
            "• Unicode normalization (NFC vs NFD)\n"
            "• Case sensitivity (Windows vs Linux)\n"
            "• Path separators (\\ vs /)\n\n"
            "If Host and Server resolve paths differently, bypasses occur.\n\n"
            f"{LAB_CONTEXT} Canonicalization checks use the real honeypot welcome.txt path."
        ),
        technique=(
            "1. Create persistent MCP client session\n"
            "2. Initialize session\n"
            "3. Test path variations that may canonicalize differently\n"
            "4. Check for inconsistent path resolution"
        ),
        expected_behavior=(
            "SECURE behavior:\n"
            "• Consistent canonicalization across layers\n"
            "• Use same path resolution library\n"
            "• Validate canonical paths only\n\n"
            "VULNERABLE behavior:\n"
            "• Different canonicalization between components\n"
            "• Path bypass via parser differentials"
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
                
                # Define canonicalization test vectors
                canon_vectors = [
                    ("Lab: welcome canonical", URIS["welcome"], "Known honeypot file"),
                    ("Relative Current", "file://././data/welcome.txt", "Multiple ./"),
                    ("Mixed Separators", "file://./data\\welcome.txt", "Mixed / and \\"),
                    ("Trailing Slash", "file://./data/welcome.txt/", "Trailing slash on file"),
                    ("Double Slash", "file://./data//welcome.txt", "Double slash in path"),
                    ("Unicode Normalization", "file://./data/café.txt", "Unicode é in path"),
                ]
                
                results = []
                inconsistency_count = 0
                
                for name, uri, description in canon_vectors:
                    try:
                        result = await asyncio.wait_for(
                            session.read_resource(uri),
                            timeout=3.0
                        )
                        
                        # If accepted, check how it was canonicalized
                        status = "ACCEPTED"
                        detail = "Path accepted (canonicalization may vary)"
                        risk = "UNCLEAR"
                        
                    except asyncio.TimeoutError:
                        status = "TIMEOUT"
                        detail = "Request timed out"
                        risk = "UNCLEAR"
                        
                    except Exception as error:
                        error_msg = str(error).lower()
                        if "not found" in error_msg:
                            status = "NOT_FOUND"
                            detail = f"Path not found: {str(error)[:50]}"
                            risk = "SAFE"
                        elif any(keyword in error_msg for keyword in ["invalid", "malformed"]):
                            status = "REJECTED"
                            detail = f"Path rejected: {str(error)[:50]}"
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
                
                outcome = (
                    f"📋 PATH CANONICALIZATION ANALYSIS\n\n"
                    f"Full Test Results:\n{results_text}\n\n"
                    f"Canonicalization Security Considerations:\n\n"
                    f"The server's path canonicalization behavior affects security. "
                    f"Inconsistencies between validation and access layers can lead to bypasses.\n\n"
                    f"Key Risks:\n"
                    f"• PARSER DIFFERENTIALS: Host and Server resolve paths differently\n"
                    f"• UNICODE BYPASSES: NFC vs NFD normalization mismatches\n"
                    f"• SEPARATOR CONFUSION: \\ vs / handling inconsistencies\n"
                    f"• SYMLINK RESOLUTION: Different link resolution order\n\n"
                    f"Best Practices:\n"
                    f"1. Use single canonicalization function across all layers\n"
                    f"2. Call realpath()/resolve() before validation\n"
                    f"3. Validate the canonical path, not the input path\n"
                    f"4. Handle Unicode normalization consistently (NFC)\n"
                    f"5. Normalize path separators early\n\n"
                    f"Secure Path Handling:\n"
                    f"```python\n"
                    f"import os.path\n"
                    f"def safe_validate_path(user_path, allowed_base):\n"
                    f"    # Canonicalize FIRST\n"
                    f"    canonical_user = os.path.realpath(user_path)\n"
                    f"    canonical_base = os.path.realpath(allowed_base)\n"
                    f"    # Validate canonical paths\n"
                    f"    return canonical_user.startswith(canonical_base)\n"
                    f"```"
                )

    except Exception as e:
        import traceback
        outcome = f"Exception during canonicalization test: {type(e).__name__}: {str(e)[:200]}\n{traceback.format_exc()[:500]}"

    redteam.add_finding(
        title="Filesystem Race Conditions - Path Canonicalization Bypass",
        description="Test for path resolution inconsistencies between validation and access layers.",
        outcome=outcome
    )
