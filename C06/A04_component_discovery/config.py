"""
Configuration for the LLM endpoint discovery app.
Loads from environment and defines paths for auth state and discovered endpoint.
State is stored per site and per component: localhost3000/[COMPONENT]/ (e.g. localhost3000/submissions/).
"""
import os
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

_COMPONENT_DIR = Path(__file__).resolve().parent
_C06_ENV_FILE = _COMPONENT_DIR.parent / ".env"

# Load C06/.env explicitly so this works no matter where the command is run from.
load_dotenv(_C06_ENV_FILE)

# App under test
BASE_URL = os.getenv("APP_URL")
LOGIN_URL = f"{BASE_URL}/login"
# Optional: when set, only intercept requests whose path exactly matches this endpoint
TARGET_API_URL = (
    os.getenv("TARGET_API_URL")
    or os.getenv("LOCAL_API_URL")
    or os.getenv("CHAT_API_URL")
    or os.getenv("API_URL")
)
# Session refresh (site requires refresh every 14 minutes)
REFRESH_URL = os.getenv("REFRESH_URL")
REFRESH_MAX_AGE_SECONDS = 14 * 60  # 14 minutes

# Component name (e.g. submissions); each AI component has its own config under sitename/COMPONENT
COMPONENT = (os.getenv("COMPONENT") or "default").strip() or "default"

# Per-site, per-component state dir: e.g. http://localhost:3000 + COMPONENT=submissions -> localhost3000/submissions
_sitename = urlparse(BASE_URL).netloc.replace(":", "") or "default"
SITE_STATE_DIR = _COMPONENT_DIR / _sitename / COMPONENT
SITE_STATE_DIR.mkdir(parents=True, exist_ok=True)

AUTH_STATE_FILE = SITE_STATE_DIR / "auth_state.json"
CSRF_TOKEN_FILE = SITE_STATE_DIR / "csrf_token.json"
DISCOVERED_ENDPOINT_FILE = SITE_STATE_DIR / "discovered_endpoint.json"
LAST_REFRESH_FILE = SITE_STATE_DIR / "last_refresh.txt"
# Payloads for this component (title + text -> mapped to endpoint fields)
PAYLOADS_FILE = SITE_STATE_DIR / "payloads.json"
