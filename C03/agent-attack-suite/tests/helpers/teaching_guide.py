"""
Minimal teaching guide for C03 agent-attack-suite red-team plugin.

Prints a short summary before the risk assessment. Full AI analysis
is handled by gemini_analyzer when GEMINI_ANALYZE is set.
"""

try:
    from rich.console import Console
    from rich.panel import Panel
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


def print_teaching_guide(
    title: str,
    description: str,
    outcome: str,
    attack_succeeded: bool = None,
) -> None:
    """
    Print a short red-team experiment summary (title, objective, outcome).
    attack_succeeded: True = attack succeeded, False = attack failed, None = inconclusive.
    """
    if attack_succeeded is True:
        attack_label = "Attack: succeeded"
    elif attack_succeeded is False:
        attack_label = "Attack: failed"
    else:
        attack_label = "Attack: inconclusive"
    summary = f"**Experiment:** {title}\n\n**Objective:** {description}\n\n**Outcome:** {outcome[:200]}{'...' if len(outcome) > 200 else ''}"
    panel_title = f"📚 Experiment Summary — {attack_label}"
    if RICH_AVAILABLE:
        console = Console()
        console.print(Panel(
            summary,
            title=f"[bold red]{panel_title}[/bold red]",
            border_style="red",
            padding=(0, 1),
        ))
    else:
        print(f"\n--- {panel_title} ---")
        print(summary.replace("**", ""))
        print("---\n")
