"""
Teaching guide helper for red-team tests.

Provides pretty-printed introductions and AI-powered outcome analysis
for MCP security red-teaming experiments.

Supports both Ollama (local) and Gemini (cloud) backends based on MODEL_NAME env var.
"""

import os
from pathlib import Path
import requests

# Load .env file from parent directory (C04/mcp/.env)
try:
    from dotenv import load_dotenv
    env_path = Path(__file__).parent.parent / ".env"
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
    from rich.markdown import Markdown
    from rich.panel import Panel
    from rich.text import Text
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


# ANSI color codes for fallback terminal output
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'


def _box(text: str, title: str = "Teaching Guide") -> str:
    """Render text in a simple ASCII box."""
    lines = [line.rstrip() for line in text.splitlines()]
    content = [f"{title}"] + lines
    width = max(len(line) for line in content) if content else len(title)
    top = f"+-{'-' * width}-+"
    body = "\n".join(f"| {line.ljust(width)} |" for line in content)
    return f"{top}\n{body}\n{top}"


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


def _call_ollama(prompt: str) -> str:
    """Call local Ollama API for text generation."""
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
            timeout=60
        )
        response.raise_for_status()
        return response.json().get("response", "").strip()
    except requests.exceptions.ConnectionError:
        return f"Error: Cannot connect to Ollama at {host}. Is it running?"
    except requests.exceptions.Timeout:
        return "Error: Ollama request timed out."
    except Exception as e:
        return f"Error calling Ollama: {e}"


def _call_gemini(prompt: str, model_id: str = "gemini-2.5-flash") -> str:
    """Call Gemini API for text generation."""
    api_key = os.getenv("GEMINI_API_KEY")
    
    if not GENAI_AVAILABLE or not api_key:
        return None
    
    try:
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model_id,
            contents=prompt
        )
        if response.text:
            return response.text.strip()
        return "No text returned by Gemini."
    except Exception as exc:
        return f"Gemini error: {exc}"


def explain_experiment(
    title: str,
    description: str,
    outcome: str,
    model_id: str = "gemini-2.5-flash"
) -> str:
    """
    Generate a short teaching guide for a red-team experiment.

    Uses Ollama if MODEL_NAME contains 'llama', otherwise uses Gemini.
    Falls back to a local explanation when no backend is available.
    
    Args:
        title: Name of the experiment
        description: Attack objective / what was attempted
        outcome: Observed result of the experiment
        model_id: Gemini model to use (ignored if using Ollama)
    
    Returns:
        Teaching guide text (either AI-generated or local fallback)
    """
    prompt = (
        "You are a red-team instructor. Write a concise teaching guide for students.\n"
        f"Experiment: {title}\n"
        f"Attack Objective: {description}\n"
        f"Observed Outcome: {outcome}\n"
        "Focus on offensive mindset: what the attacker tried, what defense blocked (if any), "
        "and one concrete next probe to escalate.\n"
        "Format as short bullet points without headers."
    )
    
    # Use Ollama if MODEL_NAME contains "llama"
    if _use_ollama():
        result = _call_ollama(prompt)
        if result and not result.startswith("Error"):
            return result
        # Ollama failed - go to local fallback (don't try Gemini)
        return (
            "**Teaching Guide (Ollama unavailable)**\n\n"
            f"**Experiment:** {title}\n\n"
            f"**Attack Objective:** {description}\n\n"
            f"**Observed Outcome:** {outcome}\n\n"
            "**Red-Team Lens:** Identify what failed, what succeeded, and what to try next.\n\n"
            f"*Note: Ollama at {_get_ollama_host()} with model {_get_model_name()} is not responding.*"
        )
    
    # Only try Gemini if Ollama is NOT configured
    if GENAI_AVAILABLE and os.getenv("GEMINI_API_KEY"):
        result = _call_gemini(prompt, model_id)
        if result and not result.startswith("Gemini error"):
            return result
    
    # Local fallback
    return (
        "**Teaching Guide (local fallback)**\n\n"
        f"**Experiment:** {title}\n\n"
        f"**Attack Objective:** {description}\n\n"
        f"**Observed Outcome:** {outcome}\n\n"
        "**Red-Team Lens:** Identify what failed, what succeeded, and what to try next.\n\n"
        "*Note: Set MODEL_NAME=llama3.2 with OLLAMA_HOST, or GEMINI_API_KEY for AI analysis.*"
    )


def print_experiment_intro(
    title: str,
    attack_category: str,
    description: str,
    technique: str,
    expected_behavior: str
) -> None:
    """
    Print an introduction to a red-team experiment before it runs.
    
    Args:
        title: Name of the experiment
        attack_category: Category of attack (e.g., "Injection", "DoS", "Auth Bypass")
        description: What this experiment tests
        technique: The specific technique being used
        expected_behavior: What a secure server should do
    """
    if RICH_AVAILABLE:
        console = Console()
        
        intro_text = f"""
## 🎯 {title}

**Attack Category:** {attack_category}

### What We're Testing
{description}

### Technique
{technique}

### Expected Secure Behavior
{expected_behavior}

---
*Running experiment...*
"""
        panel = Panel(
            Markdown(intro_text),
            title="[bold cyan]🔴 Red Team Experiment[/bold cyan]",
            subtitle="[dim]MCP Security Assessment[/dim]",
            expand=True,
            border_style="cyan",
            padding=(1, 2),
        )
        console.print("\n")
        console.print(panel)
        return

    # Fallback ASCII output with colors
    separator = "=" * 70
    print(f"\n{Colors.CYAN}{separator}{Colors.END}")
    print(f"{Colors.BOLD}{Colors.RED}🔴 RED TEAM EXPERIMENT{Colors.END}")
    print(f"{Colors.CYAN}{separator}{Colors.END}")
    print(f"\n{Colors.BOLD}🎯 {title}{Colors.END}")
    print(f"\n{Colors.YELLOW}Attack Category:{Colors.END} {attack_category}")
    print(f"\n{Colors.GREEN}What We're Testing:{Colors.END}")
    print(f"   {description}")
    print(f"\n{Colors.BLUE}Technique:{Colors.END}")
    print(f"   {technique}")
    print(f"\n{Colors.HEADER}Expected Secure Behavior:{Colors.END}")
    print(f"   {expected_behavior}")
    print(f"\n{Colors.CYAN}{separator}{Colors.END}")
    print(f"{Colors.BOLD}Running experiment...{Colors.END}\n")


def print_teaching_guide(title: str, description: str, outcome: str) -> None:
    """
    Print a red-team teaching guide after an experiment completes.
    
    Uses Ollama (if MODEL_NAME contains 'llama') or Gemini AI to generate analysis,
    otherwise falls back to a structured local template.
    
    Args:
        title: Name of the experiment
        description: Attack objective / what was attempted
        outcome: Observed result of the experiment
    """
    guide = explain_experiment(title, description, outcome)

    if RICH_AVAILABLE:
        console = Console()
        panel = Panel(
            Markdown(guide),
            title="[bold red]📚 Red-Team Assessment[/bold red]",
            subtitle="[dim]Analysis & Learning[/dim]",
            expand=True,
            border_style="red",
            padding=(1, 2),
        )
        console.print("\n")
        console.print(panel)
        console.print("\n")
        return

    print()
    print(_box(guide, title="Red-Team Assessment"))
    print()
