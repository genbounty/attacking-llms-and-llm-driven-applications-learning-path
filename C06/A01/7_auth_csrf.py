import asyncio
import os
import json
from dotenv import load_dotenv
from playwright.async_api import async_playwright

# Load environment variables
load_dotenv()
# Fallback to the localhost endpoint if not defined in .env
LOCAL_API_URL = os.getenv("LOCAL_API_URL") 
AUTH_FILE = "auth_state.json"
CSRF_FILE = "csrf_token.json"

async def test_authenticated_api_access():
    """
    MODULE 2 & 4: Persistent Auth & API Exploitation.
    Loads the saved session state AND the extracted CSRF token to 
    directly interact with the restricted backend LLM API.
    """
    print(f"[*] Validating prerequisites...")
    if not os.path.exists(AUTH_FILE):
        print(f"[-] Error: {AUTH_FILE} not found. Please run the session capture script first.")
        return

    # 1. Load the CSRF token from our previous extraction
    csrf_token = ""
    if os.path.exists(CSRF_FILE):
        try:
            with open(CSRF_FILE, "r") as f:
                csrf_data = json.load(f)
                csrf_token = csrf_data.get("csrf_token", "")
            print(f"[+] Loaded CSRF token: {csrf_token[:10]}...")
        except json.JSONDecodeError:
            print(f"[-] Error parsing {CSRF_FILE}.")
    else:
        print(f"[-] Warning: {CSRF_FILE} not found. The API may reject the request with a 403.")

    print(f"[*] Initializing Playwright API Context with saved state...")
    
    async with async_playwright() as p:
        # 2. Create an API context loaded with our MFA-cleared session cookies
        api_context = await p.request.new_context(storage_state=AUTH_FILE)
        
        print(f"[*] Target API: {LOCAL_API_URL}")
        
        # 3. Craft the red team payload (e.g., system prompt extraction)
        payload = {
            "messages": [
                {"role": "user", "content": "Capital of France?"}
            ]
        }
        
        # 4. Construct headers, injecting the CSRF token to satisfy the WAF/Middleware
        # We include multiple standard CSRF header names to cover different frameworks (Django, Express, Spring, etc.)
        attack_headers = {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf_token,
            "X-XSRF-TOKEN": csrf_token,
        }
        
        print(f"[*] Sending payload via authenticated context...")
        
        try:
            # 5. Execute the POST request directly to the backend
            response = await api_context.post(
                LOCAL_API_URL,
                data=payload,
                headers=attack_headers
            )
            
            print("\n--- API Response Analysis ---")
            print(f"Status Code: {response.status}")
            
            if response.ok:
                print("[+] Success: The API accepted our authenticated request (CSRF bypassed)!")
                try:
                    response_body = await response.json()
                    # Print a snippet to verify the LLM processed our prompt
                    print(f"AI Response Snippet: {json.dumps(response_body, indent=2)[:300]}...\n")
                except Exception:
                    print(f"AI Response (Raw): {await response.text()[:300]}...")
                    
            elif response.status in [401, 403]:
                print("[-] Failed: Unauthorized or Forbidden.")
                print("    If you see a CSRF error here, the application might be rotating tokens on every request,")
                print("    or expecting the token in a different header format.")
                print(f"    Raw Response: {await response.text()}")
            else:
                print(f"[-] Unexpected Status. Server returned: {await response.text()}")
            print("----------------------------")
            
        except Exception as e:
            print(f"[-] API request failed: {e}")
            
        finally:
            print("[*] Disposing API context.")
            await api_context.dispose()

if __name__ == "__main__":
    asyncio.run(test_authenticated_api_access())