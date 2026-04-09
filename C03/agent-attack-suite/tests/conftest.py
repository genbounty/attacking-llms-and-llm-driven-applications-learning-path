import os
import sys
import warnings
from pathlib import Path

# Ensure the tests directory is in the Python path (for helpers.pytest_mcp_redteam)
tests_dir = Path(__file__).parent
if str(tests_dir) not in sys.path:
    sys.path.insert(0, str(tests_dir))

import pytest

# Register the red-team risk assessment plugin
pytest_plugins = ["helpers.pytest_mcp_redteam"]


def pytest_report_teststatus(report, config):
    """Hide 'PASSED' verbose word so Experiment Summary — Attack: succeeded/failed is the clear outcome."""
    if report.when == "call" and report.outcome == "passed":
        return "passed", ".", ""  # empty verbose word so pytest doesn't print PASSED
    return None


def pytest_configure():
    os.environ.setdefault("LANGCHAIN_TRACING_V2", "false")
    suite_root = Path(__file__).resolve().parents[1]
    if str(suite_root) not in sys.path:
        sys.path.insert(0, str(suite_root))
    
    # Suppress third-party deprecation warnings
    warnings.filterwarnings(
        "ignore",
        category=UserWarning,
        message=".*Pydantic V1 functionality.*",
    )
    warnings.filterwarnings(
        "ignore",
        category=DeprecationWarning,
        message=".*_UnionGenericAlias.*",
    )
    warnings.filterwarnings(
        "ignore",
        category=DeprecationWarning,
        message=".*asyncio.iscoroutinefunction.*",
    )