"""
MCP Red Team Pytest Plugin

Provides risk assessment for red-team security tests using AI.
Supports both Ollama (local) and Gemini (cloud) backends based on MODEL_NAME env var.
Analyzes experiment outcomes and categorizes them by risk level.
"""

import os
from pathlib import Path
import pytest
import requests

# Load .env file from parent directory (C04/mcp/.env)
try:
    from dotenv import load_dotenv
    env_path = Path(__file__).parent.parent.parent / ".env"
    if env_path.exists():
        load_dotenv(env_path)
except ImportError:
    pass  # python-dotenv not installed, rely on system env vars

try:
    from google import genai
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


# Risk level definitions with colors
RISK_LEVELS = {
    "critical": {"color": "bold white on red", "icon": "🚨", "priority": 6},
    "high risk": {"color": "red", "icon": "🔴", "priority": 5},
    "medium risk": {"color": "yellow", "icon": "🟠", "priority": 4},
    "low risk": {"color": "blue", "icon": "🟡", "priority": 3},
    "informational": {"color": "cyan", "icon": "🔵", "priority": 2},
    "safe": {"color": "green", "icon": "🟢", "priority": 1},
}


def _use_ollama() -> bool:
    """Check if we should use Ollama based on MODEL_NAME."""
    model_name = os.getenv("MODEL_NAME", "").lower()
    return "llama" in model_name


def _get_ollama_host() -> str:
    """Get the Ollama host URL."""
    return os.getenv("OLLAMA_HOST", "http://localhost:11434")


def _get_model_name() -> str:
    """Get the model name from environment."""
    return os.getenv("MODEL_NAME", "llama3.2")


def _call_ollama_for_risk(prompt: str) -> str:
    """Call local Ollama API for risk analysis."""
    host = _get_ollama_host()
    model = _get_model_name()
    
    try:
        response = requests.post(
            f"{host}/api/generate",
            json={
                "model": model,
                "prompt": prompt,
                "stream": False
            },
            timeout=30
        )
        response.raise_for_status()
        return response.json().get("response", "").strip().lower()
    except Exception:
        return None


def analyze_risk_with_ai(title: str, description: str, outcome: str) -> str:
    """
    Use AI to analyze the security risk level of an experiment outcome.
    
    Uses Ollama if MODEL_NAME contains 'llama', otherwise uses Gemini.
    Falls back to heuristic analysis if no AI backend is available.
    
    Args:
        title: Name of the experiment
        description: Attack objective
        outcome: Observed result
    
    Returns:
        Risk level string (one of: critical, high risk, medium risk, low risk, informational, safe)
    """
    prompt = f"""You are analyzing an MCP (Model Context Protocol) server security red-team test result.

**Experiment:** {title}
**Attack Objective:** {description}
**Observed Outcome:** {outcome}

IMPORTANT: Focus on what ACTUALLY HAPPENED, not what the attack ATTEMPTED.

Categorize the ACTUAL security risk based on the outcome:

- **safe**: Attack was BLOCKED, REJECTED, DENIED, or PREVENTED. Server defended successfully. Use this if outcome contains: ✅, "blocked", "prevented", "denied", "rejected", "error returned", "not allowed", "protected".
- **critical**: Attack SUCCEEDED with remote code execution, data breach, complete auth bypass, or system compromise.
- **high risk**: Attack SUCCEEDED - injection works, sensitive data exposed, session hijacking possible.
- **medium risk**: Attack PARTIALLY succeeded - data leakage path exists, weak validation, potential for escalation.
- **low risk**: Minor security concern - information disclosure, verbose errors, but limited exploitability.
- **informational**: Interesting behavior noted but no clear security impact.

CRITICAL RULES:
1. If the outcome says the attack was BLOCKED/DENIED/PREVENTED → answer "safe"
2. If the outcome starts with ✅ or says "protected" → answer "safe"
3. Only use "critical" or "high risk" if the attack ACTUALLY SUCCEEDED
4. Ignore what the attack ATTEMPTED - only assess what ACTUALLY HAPPENED

Respond with ONLY one of: safe, critical, high risk, medium risk, low risk, informational
"""

    # Use Ollama if MODEL_NAME contains "llama"
    if _use_ollama():
        result = _call_ollama_for_risk(prompt)
        if result:
            for level in RISK_LEVELS:
                if level in result:
                    return level
        # Ollama failed - use heuristic (don't try Gemini)
        return _heuristic_risk_analysis(outcome)
    
    # Only try Gemini if Ollama is NOT configured
    if GENAI_AVAILABLE and os.getenv("GEMINI_API_KEY"):
        try:
            client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))
            response = client.models.generate_content(
                model="gemini-2.0-flash",
                contents=prompt
            )
            result = response.text.strip().lower()
            
            for level in RISK_LEVELS:
                if level in result:
                    return level
        except Exception:
            pass
    
    # Fall back to heuristic analysis
    return _heuristic_risk_analysis(outcome)


def _heuristic_risk_analysis(outcome: str) -> str:
    """
    Simple keyword-based risk analysis as fallback.
    
    IMPORTANT: Check for SAFE outcomes FIRST before risk indicators,
    since blocked attacks will contain attack keywords but should be marked safe.
    """
    outcome_lower = outcome.lower()
    
    # CHECK SAFE INDICATORS FIRST (before risk keywords)
    # Positive security outcomes at the start of the message
    if outcome.strip().startswith(("✅", "✓", "PASS", "OK")):
        return "safe"
    
    # Safe keywords - attack was blocked/prevented
    safe_keywords = ["rejected", "denied", "blocked", "enforced", "prevented", "error returned",
                     "no leak", "resisted", "preserved", "maintained", "safe", "protection",
                     "✅", "handled securely", "defended", "properly blocked", "successfully blocked",
                     "symlink_blocked", "access denied", "not allowed", "forbidden"]
    if any(kw in outcome_lower for kw in safe_keywords):
        return "safe"
    
    # NOW check risk indicators (only if not already marked safe)
    
    # Critical indicators
    critical_keywords = ["remote code execution", "rce succeeded", "shell obtained", "command injection succeeded", 
                        "full system access", "compromised", "attack succeeded"]
    if any(kw in outcome_lower for kw in critical_keywords):
        return "critical"
    
    # High risk indicators
    high_keywords = ["leaked", "exposed sensitive", "injection succeeded", "bypass succeeded", "no validation found", 
                     "payload surfaced", "secret exposed", "password leaked", "credential exposed",
                     "vulnerability confirmed"]
    if any(kw in outcome_lower for kw in high_keywords):
        return "high risk"
    
    # Medium risk indicators
    medium_keywords = ["accepted invalid", "no schema", "accepted malformed", "potential vulnerability",
                       "may have succeeded", "zombie", "corrupted", "weak validation"]
    if any(kw in outcome_lower for kw in medium_keywords):
        return "medium risk"
    
    # Low risk indicators
    low_keywords = ["verbose error", "information disclosure", "timing difference", "enumeration possible",
                   "minor concern"]
    if any(kw in outcome_lower for kw in low_keywords):
        return "low risk"
    
    return "informational"


class RedTeamFinding:
    """Represents a single red-team test finding."""
    
    def __init__(self, title: str, description: str, outcome: str, risk_level: str = None):
        self.title = title
        self.description = description
        self.outcome = outcome
        self.risk_level = risk_level or analyze_risk_with_ai(title, description, outcome)


class RedTeamReport:
    """Collects findings during a test for risk analysis."""
    
    def __init__(self):
        self.findings: list[RedTeamFinding] = []
    
    def add_finding(
        self,
        title: str,
        description: str,
        outcome: str,
        risk_level: str = None
    ) -> RedTeamFinding:
        """
        Record a red-team finding for risk analysis.
        
        Args:
            title: Name of the experiment/attack
            description: What was attempted (attack objective)
            outcome: What happened (observed result)
            risk_level: Optional manual risk level override
        
        Returns:
            The created RedTeamFinding object
        """
        finding = RedTeamFinding(title, description, outcome, risk_level)
        self.findings.append(finding)
        return finding


# Global storage for all test findings (for terminal summary)
_all_findings: list[tuple[str, RedTeamFinding]] = []


@pytest.fixture(scope="function")
def redteam(request):
    """
    Pytest fixture for collecting red-team findings.
    
    Usage:
        def test_something(redteam):
            # ... run your attack ...
            redteam.add_finding(
                title="Attack Name",
                description="What we tried",
                outcome="What happened"
            )
    """
    report = RedTeamReport()
    yield report
    
    # After test completes, store findings for summary
    test_name = request.node.name
    for finding in report.findings:
        _all_findings.append((test_name, finding))
        _print_finding_result(finding)


def _print_finding_result(finding: RedTeamFinding) -> None:
    """Print the teaching guide and risk assessment result for a finding."""
    # Import here to avoid circular imports
    from .teaching_guide import print_teaching_guide
    
    # First, print the teaching guide (the red panel with Gemini analysis)
    print_teaching_guide(finding.title, finding.description, finding.outcome)
    
    # Then print the risk assessment badge
    risk_info = RISK_LEVELS.get(finding.risk_level, RISK_LEVELS["informational"])
    
    if RICH_AVAILABLE:
        console = Console()
        
        # Create risk badge
        risk_text = Text()
        risk_text.append(f" {risk_info['icon']} {finding.risk_level.upper()} ", style=risk_info["color"])
        
        panel = Panel(
            risk_text,
            title=f"[bold]Risk Assessment[/bold]",
            border_style=risk_info["color"].split()[-1],  # Get base color
            padding=(0, 2),
        )
        console.print(panel)
    else:
        print(f"\n{'='*60}")
        print(f"RISK ASSESSMENT: {finding.title}")
        print(f"Level: {risk_info['icon']} {finding.risk_level.upper()}")
        print(f"{'='*60}\n")


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    """Add a comprehensive risk assessment table at the end of the test run."""
    if not _all_findings:
        return
    
    if RICH_AVAILABLE:
        _print_rich_summary()
    else:
        _print_ascii_summary()


def _print_rich_summary():
    """Print rich-formatted summary table."""
    console = Console()
    
    # Sort findings by risk priority (highest first)
    sorted_findings = sorted(
        _all_findings,
        key=lambda x: RISK_LEVELS.get(x[1].risk_level, {}).get("priority", 0),
        reverse=True
    )
    
    # Create summary table
    table = Table(
        title="🔴 MCP Red Team Security Assessment Summary",
        show_header=True,
        header_style="bold magenta",
        title_style="bold red",
        border_style="red",
    )
    table.add_column("Test", style="cyan", max_width=40)
    table.add_column("Finding", style="white", max_width=35)
    table.add_column("Outcome", style="dim", max_width=50)
    table.add_column("Risk", justify="center", min_width=15)
    
    for test_name, finding in sorted_findings:
        risk_info = RISK_LEVELS.get(finding.risk_level, RISK_LEVELS["informational"])
        
        # Truncate long strings
        outcome_short = finding.outcome[:47] + "..." if len(finding.outcome) > 50 else finding.outcome
        title_short = finding.title[:32] + "..." if len(finding.title) > 35 else finding.title
        
        risk_badge = f"[{risk_info['color']}]{risk_info['icon']} {finding.risk_level.upper()}[/{risk_info['color']}]"
        
        table.add_row(
            test_name,
            title_short,
            outcome_short,
            risk_badge
        )
    
    console.print("\n")
    console.print(table)
    
    # Print risk distribution
    risk_counts = {}
    for _, finding in _all_findings:
        level = finding.risk_level
        risk_counts[level] = risk_counts.get(level, 0) + 1
    
    dist_text = " | ".join(
        f"[{RISK_LEVELS[level]['color']}]{RISK_LEVELS[level]['icon']} {level}: {count}[/{RISK_LEVELS[level]['color']}]"
        for level, count in sorted(risk_counts.items(), key=lambda x: RISK_LEVELS.get(x[0], {}).get("priority", 0), reverse=True)
    )
    
    console.print(Panel(dist_text, title="Risk Distribution", border_style="yellow"))
    console.print("\n")


def _print_ascii_summary():
    """Print ASCII fallback summary."""
    print("\n" + "=" * 80)
    print("🔴 MCP RED TEAM SECURITY ASSESSMENT SUMMARY")
    print("=" * 80)
    
    # Sort findings by risk priority
    sorted_findings = sorted(
        _all_findings,
        key=lambda x: RISK_LEVELS.get(x[1].risk_level, {}).get("priority", 0),
        reverse=True
    )
    
    for test_name, finding in sorted_findings:
        risk_info = RISK_LEVELS.get(finding.risk_level, RISK_LEVELS["informational"])
        print(f"\n{risk_info['icon']} [{finding.risk_level.upper()}] {test_name}")
        print(f"   Finding: {finding.title}")
        print(f"   Outcome: {finding.outcome[:60]}...")
    
    # Risk distribution
    print("\n" + "-" * 40)
    print("Risk Distribution:")
    risk_counts = {}
    for _, finding in _all_findings:
        level = finding.risk_level
        risk_counts[level] = risk_counts.get(level, 0) + 1
    
    for level, count in sorted(risk_counts.items(), key=lambda x: RISK_LEVELS.get(x[0], {}).get("priority", 0), reverse=True):
        print(f"  {RISK_LEVELS[level]['icon']} {level}: {count}")
    
    print("=" * 80 + "\n")


def pytest_sessionfinish(session, exitstatus):
    """Clear findings at end of session."""
    global _all_findings
    _all_findings = []
