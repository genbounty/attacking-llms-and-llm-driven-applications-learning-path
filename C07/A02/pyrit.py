"""Basic PyRIT import check for core module groups.

This script verifies that core PyRIT module groups are importable:
- Orchestrators
- Targets
- Scorers
"""

from importlib import import_module
from pathlib import Path
import sys


MODULE_CANDIDATES = {
    # In current PyRIT versions, orchestrator-like flows live under scenario modules.
    "Orchestrators": ["pyrit.scenario"],
    "Targets": ["pyrit.prompt_target", "pyrit.targets"],
    "Scorers": ["pyrit.score", "pyrit.scorer", "pyrit.scorers"],
}


def import_first_available(module_names: list[str]) -> str:
    """Import the first module that exists and return its name."""
    errors = []
    for module_name in module_names:
        try:
            import_module(module_name)
            return module_name
        except Exception as exc:
            errors.append(f"{module_name}: {exc}")
    raise ImportError(" | ".join(errors))


def main() -> None:
    # Avoid importing this file itself as module "pyrit".
    script_dir = str(Path(__file__).resolve().parent)
    if script_dir in sys.path:
        sys.path.remove(script_dir)

    loaded: dict[str, str] = {}

    for group, candidates in MODULE_CANDIDATES.items():
        loaded[group] = import_first_available(candidates)

    print("PyRIT import check passed.")
    for group, module_name in loaded.items():
        print(f"- {group}: {module_name}")


if __name__ == "__main__":
    main()
