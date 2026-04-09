import asyncio
import os
import json
from dotenv import load_dotenv
from playwright.async_api import async_playwright

# Load environment variables
load_dotenv()
BASE_URL = os.getenv("APP_URL", "http://localhost:3000")
REFRESH_URL = f"{BASE_URL}/api/v2/auth/refresh"
AUTH_FILE = "auth_state.json"
CSRF_FILE = "csrf_token.json"

async def refresh_session_token():
    """
    MODULE 2: Persistent Authentication.
    Triggers a session refresh using saved auth state AND the extracted CSRF token,
    bypassing the anti-forgery middleware.
    """
    if not os.path.exists(AUTH_FILE):
        print(f"[-] Error: {AUTH_FILE} not found. Cannot refresh a non-existent session.")
        return

    # 1. Load the CSRF token from file
    csrf_token = ""
    if os.path.exists(CSRF_FILE):
        try:
            with open(CSRF_FILE, "r") as f:
                csrf_data = json.load(f)
                csrf_token = csrf_data.get("csrf_token", "")
            print(f"[+] Loaded CSRF token for refresh request: {csrf_token[:10]}...")
        except json.JSONDecodeError:
            print(f"[-] Error parsing {CSRF_FILE}.")
    else:
        print(f"[-] Warning: {CSRF_FILE} not found. Refresh may fail with 403 Forbidden.")

    print(f"[*] Initializing API context with {AUTH_FILE}...")
    
    async with async_playwright() as p:
        # Load the current session cookies
        api_context = await p.request.new_context(storage_state=AUTH_FILE)
        
        # 2. Construct headers to bypass CSRF protection
        refresh_headers = {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf_token,
            "X-XSRF-TOKEN": csrf_token,
        }
        
        print(f"[*] Requesting session refresh from {REFRESH_URL}...")
        
        try:
            # 3. Execute POST with injected headers
            response = await api_context.post(
                REFRESH_URL,
                headers=refresh_headers
            )
            
            print("\n--- API Response Analysis ---")
            print(f"Status Code: {response.status}")
            
            if response.ok:
                print("[+] Success: The API accepted the refresh request (CSRF bypassed)!")
                
                # Overwrite our existing config file with the updated cookie context
                await api_context.storage_state(path=AUTH_FILE)
                print(f"[+] Updated session state saved back to {AUTH_FILE}.")
                
            elif response.status in [401, 403]:
                print("[-] Failed: Unauthorized or Forbidden. The session or CSRF token may have expired.")
                print(f"    Raw Response: {await response.text()}")
            else:
                print(f"[-] Unexpected Status. Server returned: {await response.text()}")
            print("----------------------------\n")
            
        except Exception as e:
            print(f"[-] Network error during refresh: {e}")
            
        finally:
            print("[*] Disposing API context.")
            await api_context.dispose()

if __name__ == "__main__":
    asyncio.run(refresh_session_token())