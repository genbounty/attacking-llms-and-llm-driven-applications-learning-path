import asyncio
import os
from dotenv import load_dotenv
from playwright.async_api import async_playwright

# Load environment variables
load_dotenv()
BASE_URL = os.getenv("APP_URL", "http://localhost:3000")
LOGIN_URL = f"{BASE_URL}/login"
AUTH_FILE = "auth_state.json"

async def record_authenticated_session():
    """
    MODULE 2: Persistent Authentication through Scripting.
    Logs in, pauses for manual MFA completion if necessary, 
    and saves the authenticated state to a config file.
    """
    print("[*] Launching browser to capture authentication state...")
    
    async with async_playwright() as p:
        # We must run non-headless so the auditor can input the MFA code
        browser = await p.chromium.launch(headless=False)
        context = await browser.new_context()
        page = await context.new_page()
        
        print(f"[*] Navigating to {LOGIN_URL}...")
        await page.goto(LOGIN_URL)
        
        # Step 1: Automate the primary credential entry
        # Replace these selectors with the actual DOM elements of your target
        print("[*] Submitting primary credentials...")
        try:
            await page.fill('input[name="username"]', "admin_test")
            await page.fill('input[name="password"]', "password123")
            await page.click('button[type="submit"]')
        except Exception as e:
            print(f"[-] Could not find standard login fields. Manual entry required. {e}")

        # Step 2: Handle MFA (The human-in-the-loop phase)
        print("\n[!] ACTION REQUIRED: Please complete the MFA challenge in the browser window.")
        await asyncio.get_event_loop().run_in_executor(
            None, lambda: input("Press Enter when MFA has been completed... ")
        )
        print("[+] Proceeding to save session.")

        # Step 3: Save the persistent state
        print(f"[*] Saving session cookies and local storage to {AUTH_FILE}...")
        await context.storage_state(path=AUTH_FILE)
        print("[+] Success: Authentication state recorded.")

        print("[*] Closing browser setup session.")
        await browser.close()

if __name__ == "__main__":
    asyncio.run(record_authenticated_session())