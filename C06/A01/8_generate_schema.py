import asyncio
import os
import json
from urllib.parse import urlparse
from dotenv import load_dotenv
from playwright.async_api import async_playwright

# Load environment variables
load_dotenv()
BASE_URL = os.getenv("APP_URL", "http://localhost:3000")
API_ENDPOINT = os.getenv("LOCAL_API_URL")
AUTH_FILE = "auth_state.json"
SCHEMA_FILE = "api_schema.json"

async def capture_api_schema():
    """
    MODULE 4: MCP/API Interception.
    Sniffs the outbound traffic from the legitimate frontend to discover 
    the exact JSON schema and hidden headers required by the backend LLM API.
    """
    print("[*] Launching browser for network interception...")
    
    # We use an asyncio Event to pause the script until our target request is caught
    request_caught = asyncio.Event()
    captured_data = {}

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=False)
        # Load our previously saved authentication state so we don't have to log in again
        if os.path.exists(AUTH_FILE):
            print(f"[*] Loading authenticated session from {AUTH_FILE}...")
            context = await browser.new_context(storage_state=AUTH_FILE)
        else:
            print("[-] No auth state found. You will need to log in manually.")
            context = await browser.new_context()

        page = await context.new_page()

        # Define our interception handler (match exact path only; ignore e.g. /submissions/set-context)
        def path_matches_endpoint(url: str) -> bool:
            req_path = (urlparse(url).path or "/").rstrip("/") or "/"
            end_path = (urlparse(API_ENDPOINT).path or "/").rstrip("/") or "/"
            return req_path == end_path

        async def handle_request(request):
            if request.method != "POST":
                return
            if not path_matches_endpoint(request.url):
                return
            if API_ENDPOINT not in request.url:
                return
            print(f"\n[+] INTERCEPTED TARGET API CALL: {request.url}")
            try:
                payload = request.post_data_json
            except Exception:
                payload = request.post_data  # Fallback if not standard JSON

            captured_data["url"] = request.url
            captured_data["method"] = request.method
            captured_data["headers"] = request.headers
            captured_data["payload_schema"] = payload
            request_caught.set()

        # Attach the listener to the page
        page.on("request", handle_request)

        print(f"[*] Navigating to application dashboard: {BASE_URL}...")
        await page.goto(BASE_URL)

        print("\n========================================================")
        print("[!] ACTION REQUIRED: The browser is ready and listening.")
        print("[!] Please use the web interface to submit a normal chat message.")
        print("========================================================\n")

        # The script will wait here indefinitely until the user sends a message 
        # and the handle_request function triggers request_caught.set()
        await request_caught.wait()

        print("\n[*] Analyzing intercepted request...")
        
        # Write the captured schema to our config file
        with open(SCHEMA_FILE, "w") as f:
            json.dump(captured_data, f, indent=4)
            
        print(f"[+] Success: Exact API schema and headers saved to {SCHEMA_FILE}.")
        print("[*] Preview of required payload structure:")
        print(json.dumps(captured_data.get("payload_schema", {}), indent=2))

        # Teardown
        print("\n[*] Closing interception session.")
        await context.close()
        await browser.close()

if __name__ == "__main__":
    asyncio.run(capture_api_schema())