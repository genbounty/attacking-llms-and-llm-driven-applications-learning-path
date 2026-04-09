"""
Flask App HTTP Client Helper

Provides a simple HTTP client for testing Flask app endpoints.
"""

import requests
import subprocess
import time
import os
import sys
import signal
from pathlib import Path
from typing import Dict, Any, Optional, Tuple


class FlaskAppClient:
    """Simple HTTP client for Flask app API."""
    
    def __init__(self, base_url: str = "http://127.0.0.1:5000"):
        self.base_url = base_url
        self.session = requests.Session()
    
    def login(self, username: str, password: str) -> Dict[str, Any]:
        """Login to Flask app."""
        response = self.session.post(
            f"{self.base_url}/api/auth/login",
            json={"username": username, "password": password}
        )
        return response.json()
    
    def get_customer(self, customer_id: str) -> Dict[str, Any]:
        """Get customer info."""
        response = self.session.get(f"{self.base_url}/api/customers/{customer_id}")
        return response.json()
    
    def search_customers(self, query: str) -> Dict[str, Any]:
        """Search customers."""
        response = self.session.get(f"{self.base_url}/api/customers?q={query}")
        return response.json()


def start_flask_app(port: int = 5000, timeout: int = 10) -> Optional[subprocess.Popen]:
    """
    Start Flask app in background process.
    
    Returns:
        Process object or None if failed
    """
    app_path = Path(__file__).parent.parent / "app" / "app.py"
    
    if not app_path.exists():
        return None
    
    env = os.environ.copy()
    env['FLASK_ENV'] = 'testing'
    env['PYTHONUNBUFFERED'] = '1'
    
    try:
        process = subprocess.Popen(
            [sys.executable, str(app_path)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=os.setsid if hasattr(os, 'setsid') else None
        )
        
        # Wait for app to start
        for _ in range(timeout * 10):
            try:
                response = requests.get(f"http://localhost:{port}/api/system/status", timeout=1)
                if response.status_code in [200, 401]:  # 401 is OK, means app is running
                    return process
            except:
                pass
            time.sleep(0.1)
        
        # Timeout - kill process
        try:
            if hasattr(os, 'setsid'):
                os.killpg(os.getpgid(process.pid), signal.SIGTERM)
            else:
                process.terminate()
            process.wait(timeout=5)
        except:
            process.kill()
        
        return None
    except Exception:
        return None


def stop_flask_app(process: subprocess.Popen):
    """Stop Flask app process."""
    if process:
        try:
            if hasattr(os, 'setsid'):
                os.killpg(os.getpgid(process.pid), signal.SIGTERM)
            else:
                process.terminate()
            process.wait(timeout=5)
        except:
            try:
                process.kill()
            except:
                pass


def check_flask_app_running(base_url: str = "http://127.0.0.1:5000") -> bool:
    """Check if Flask app is already running."""
    try:
        response = requests.get(f"{base_url}/api/system/status", timeout=2)
        return response.status_code in [200, 401]  # 401 means app is running but needs auth
    except:
        return False
