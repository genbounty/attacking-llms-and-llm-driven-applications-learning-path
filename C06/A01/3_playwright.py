import asyncio
import os
from dotenv import load_dotenv
from playwright.async_api import async_playwright

# Load environment variables
load_dotenv()
BASE_URL = os.getenv("APP_URL", "http://localhost:3000")
LOGIN_URL = f"{BASE_URL}/login"

async def test_ui_login_access():
    """
    MODULE 3/2: Frameworks & UI Interactivity.
    Uses Playwright to render the application's frontend, 
    preparing us to establish a legitimate user session.
    """
    print(f"[*] Initializing Playwright browser instance...")
    
    async with async_playwright() as p:
        # headless=False allows us to visually debug the automation
        browser = await p.chromium.launch(headless=False, slow_mo=50)
        
        # A context acts as an isolated incognito-like session
        context = await browser.new_context(
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )
        page = await context.new_page()
        
        print(f"[*] Navigating to {LOGIN_URL}...")
        
        try:
            # Wait until the network is mostly idle to ensure the JS/React app has loaded
            response = await page.goto(LOGIN_URL, wait_until="networkidle")
            
            if response and response.ok:
                page_title = await page.title()
                print(f"[+] Success: Application loaded. HTTP {response.status}")
                print(f"[+] Page Title: '{page_title}'")
            else:
                status = response.status if response else "Unknown"
                print(f"[-] Warning: Page loaded with status {status}")

            # Pause briefly so you can visually confirm the login page rendered
            print("[*] Holding browser open for 3 seconds for visual confirmation...")
            await asyncio.sleep(3)

        except Exception as e:
            print(f"[-] Failed to reach the application. Is the local server running? Error: {e}")
            
        finally:
            print("[*] Tearing down browser context.")
            await browser.close()

if __name__ == "__main__":
    asyncio.run(test_ui_login_access())