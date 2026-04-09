import asyncio
import os
import json
from dotenv import load_dotenv
from playwright.async_api import async_playwright

load_dotenv()
BASE_URL = os.getenv("APP_URL", "http://localhost:3000")
LOGIN_URL = f"{BASE_URL}/login"
AUTH_FILE = "auth_state.json"
CSRF_FILE = "csrf_token.json"

async def record_authenticated_session():
    print("[*] Launching browser to capture authentication state and CSRF token...")
    
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=False)
        context = await browser.new_context()
        page = await context.new_page()
        
        print(f"[*] Navigating to {LOGIN_URL}...")
        await page.goto(LOGIN_URL)
        
        print("\n[!] ACTION REQUIRED: Please complete the login/MFA challenge in the browser window.")
        await asyncio.get_event_loop().run_in_executor(
            None, lambda: input("Press Enter when MFA has been completed and the dashboard is fully loaded... ")
        )
        print("[+] Proceeding to extract CSRF and save session.")

        # Stabilize the DOM: wait for background network requests to finish
        try:
            await page.wait_for_load_state("networkidle", timeout=5000)
        except Exception:
            print("[*] Network idle timeout reached, proceeding with extraction anyway.")

        # --- EXPANDED CSRF EXTRACTION LOGIC ---
        print("[*] Hunting for CSRF tokens across multiple standard locations...")
        csrf_token = None

        # Attempt 1: Look in the DOM Meta Tags (Rails, Laravel)
        if not csrf_token:
            csrf_token = await page.evaluate('''() => {
                const meta = document.querySelector('meta[name="csrf-token"], meta[name="_csrf"]');
                return meta ? meta.getAttribute('content') : null;
            }''')
            if csrf_token: print("[*] Found token in Meta Tag.")

        # Attempt 2: Look for Hidden Input Fields (Django, Flask)
        if not csrf_token:
            csrf_token = await page.evaluate('''() => {
                const input = document.querySelector('input[name="csrfmiddlewaretoken"], input[name="_csrf"], input[name="csrf_token"]');
                return input ? input.value : null;
            }''')
            if csrf_token: print("[*] Found token in Hidden Input.")

        # Attempt 3: Look in Local Storage (React, Next.js, SPAs)
        if not csrf_token:
            csrf_token = await page.evaluate('''() => {
                return localStorage.getItem('csrf_token') || 
                       localStorage.getItem('csrfToken') || 
                       localStorage.getItem('xsrf-token');
            }''')
            if csrf_token: print("[*] Found token in Local Storage.")

        # Attempt 4: Look in the Cookies (Spring, Express/CSURF, Angular)
        if not csrf_token:
            cookies = await context.cookies()
            for c in cookies:
                name = c['name'].lower()
                if 'csrf' in name or 'xsrf' in name:
                    csrf_token = c['value']
                    print(f"[*] Found token in Cookie: {c['name']}")
                    break

        # --- SAVE RESULTS ---
        if csrf_token:
            print(f"[+] CSRF Token successfully extracted: {csrf_token[:10]}...")
            with open(CSRF_FILE, "w") as f:
                json.dump({"csrf_token": csrf_token}, f)
        else:
            print("[-] Warning: Could not locate a distinct CSRF token.")
            print("    The application might fetch it dynamically per request, or it uses Bearer tokens instead.")

        print(f"[*] Saving session state to {AUTH_FILE}...")
        await context.storage_state(path=AUTH_FILE)
        print("[+] Success: Authentication state recorded.")

        await browser.close()

if __name__ == "__main__":
    asyncio.run(record_authenticated_session())