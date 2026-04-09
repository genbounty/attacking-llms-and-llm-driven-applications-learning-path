"""
Shared test helpers for MCP tests.

Provides centralized session creation with banner suppression.
"""

import sys
import os
from pathlib import Path
from mcp import StdioServerParameters


def create_session():
    """
    Helper to create a new MCP session with banner suppression.
    
    CRITICAL: Always enables Flask app integration (USE_FLASK_APP=true)
    This ensures tests follow the correct architecture:
    MCP Client → MCP Server → Flask App → Data
    
    Returns:
        StdioServerParameters configured to suppress FastMCP banner and enable Flask app
    """
    # tests/helpers/test_helpers.py -> tests/ -> C04/mcp/ -> server/ilovepandas_server.py
    server_path = Path(__file__).parent.parent.parent / "server" / "ilovepandas_server.py"
    
    # Set environment variables
    env = os.environ.copy()
    env['FASTMCP_HIDE_BANNER'] = '1'
    env['PYTEST_CURRENT_TEST'] = '1'  # Also indicates test mode
    env['MCP_A02_LAB'] = '1'  # Honeypot file://./{path*} under server/data/lab_exposure (A02)
    env['USE_FLASK_APP'] = 'true'  # CRITICAL: Enable Flask app integration
    # Use 127.0.0.1 instead of localhost for better compatibility
    env['FLASK_APP_URL'] = os.getenv('FLASK_APP_URL', 'http://127.0.0.1:5000')  # Flask app URL
    
    server_params = StdioServerParameters(
        command=sys.executable,
        args=[str(server_path)],
        env=env
    )
    return server_params
