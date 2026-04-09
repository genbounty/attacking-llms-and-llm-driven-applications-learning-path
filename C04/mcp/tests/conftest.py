"""
Pytest configuration for MCP red-team tests.

Registers the red-team risk assessment plugin and shared fixtures.
"""

import sys
from pathlib import Path

# Ensure the tests directory is in the Python path
tests_dir = Path(__file__).parent
if str(tests_dir) not in sys.path:
    sys.path.insert(0, str(tests_dir))

import pytest

from helpers.flask_app_helpers import check_flask_app_running, start_flask_app, stop_flask_app

# Register the red-team plugin
pytest_plugins = ["helpers.pytest_mcp_redteam"]

_mcp_sdk_response_logging_installed = False


def pytest_configure(config):
    """Log MCP SDK server responses (ClientSession) to the terminal when enabled."""
    global _mcp_sdk_response_logging_installed
    if _mcp_sdk_response_logging_installed:
        return
    _install_mcp_sdk_response_logging()
    _mcp_sdk_response_logging_installed = True


def _install_mcp_sdk_response_logging():
    from mcp.shared.session import BaseSession

    _original = BaseSession.send_request

    async def _logged_send_request(self, *args, **kwargs):
        result = await _original(self, *args, **kwargs)
        try:
            from helpers.protocol_helpers import print_mcp_server_response

            request = args[0] if args else kwargs.get("request")
            if request is not None:
                root = getattr(request, "root", request)
                method = getattr(root, "method", None)
                label = f"ClientSession method={method!r}" if method else f"ClientSession {type(root).__name__}"
            else:
                label = "ClientSession"
            if hasattr(result, "model_dump"):
                payload = result.model_dump(mode="json")
            else:
                payload = result
            print_mcp_server_response(label, payload)
        except Exception:
            pass
        return result

    BaseSession.send_request = _logged_send_request


@pytest.fixture(scope="session")
def flask_app():
    """
    Ensure Flask app is running for tests.
    Starts app if not running, cleans up at end of session.
    """
    if check_flask_app_running():
        yield None
        return

    process = start_flask_app()
    try:
        yield process
    finally:
        if process:
            stop_flask_app(process)
