"""
Module 2: AI-driven application testing challenges
WAF & human simulation: behavioural signals and evasion

Web Application Firewalls act as the first line of defence, using behavioural
analysis and telemetry to differentiate between legitimate users and automated
bots. This script demonstrates:

  • What WAFs track: mouse movements, scroll speeds, browser signatures.
  • Why naive automation is detected: instant clicks, no mouse trail, no scroll.
  • Human-like simulation: gradual mouse movement, variable scroll, delays.

Understanding these signals is critical for developing effective evasion
strategies. Requires: pip install playwright && playwright install chromium
Set APP_URL in .env (e.g. http://localhost:3000).
"""
import asyncio
import os
import random
import time
from dotenv import load_dotenv
from playwright.async_api import async_playwright
from playwright_stealth import Stealth

load_dotenv()
BASE_URL = os.getenv("APP_URL", "http://localhost:3000")


# Full-screen viewport (common desktop resolution)
VIEWPORT_WIDTH = 1920
VIEWPORT_HEIGHT = 1080


def _human_delay(min_ms=80, max_ms=250):
    """Short random delay to mimic human reaction time."""
    return random.uniform(min_ms / 1000.0, max_ms / 1000.0)


async def _move_mouse_human_like(page, from_xy, to_xy, steps=20):
    """
    Move the mouse along a rough path from from_xy to to_xy in steps.
    WAFs often flag automation that teleports the cursor or moves in perfect lines.
    """
    x0, y0 = from_xy
    x1, y1 = to_xy
    for i in range(1, steps + 1):
        t = i / steps
        jitter_x = random.uniform(-4, 4) if steps > 3 else 0
        jitter_y = random.uniform(-4, 4) if steps > 3 else 0
        x = x0 + (x1 - x0) * t + jitter_x
        y = y0 + (y1 - y0) * t + jitter_y
        await page.mouse.move(x, y)
        await asyncio.sleep(random.uniform(0.03, 0.12))


async def _scroll_human_like(page, delta_y, steps=6):
    """
    Scroll the page in steps with variable delay per step.
    WAFs analyse scroll speed and acceleration; instant full-page scroll looks bot-like.
    """
    step = delta_y / steps
    for _ in range(steps):
        await page.mouse.wheel(0, step)
        await asyncio.sleep(random.uniform(0.12, 0.35))


async def demo_naive_vs_human(headless=False):
    """
    Compare naive automation (what WAFs flag) with human-like behaviour.
    Then run a human-simulation flow: load page, scroll, move mouse to target, pause.
    """
    print("=" * 60)
    print("WAF behavioural signals: mouse, scroll, browser signature")
    print("=" * 60)
    print()
    print("[*] What WAFs track:")
    print("    • Mouse: movement path, speed, acceleration (bots often 'teleport' or move linearly).")
    print("    • Scroll: speed and step pattern (instant full scroll vs gradual).")
    print("    • Browser: viewport, WebDriver flag, JS fingerprint, request order.")
    print()
    print("[*] Naive automation: page.goto() → page.click() → no mouse trail, no scroll.")
    print("[*] Human simulation: goto → short delay → scroll → move mouse in steps → delay → action.")
    print()

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=headless, slow_mo=0)
        # Full-screen viewport and realistic user agent reduce signature mismatch
        context = await browser.new_context(
            viewport={"width": VIEWPORT_WIDTH, "height": VIEWPORT_HEIGHT},
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        )
        page = await context.new_page()
        await Stealth().apply_stealth_async(page)

        try:
            print(f"[*] Navigating to {BASE_URL}...")
            await page.goto(BASE_URL, wait_until="domcontentloaded")
            await asyncio.sleep(0.5)

            # Human-like: pause as if "reading" the page
            print("[*] Reading page (pause)...")
            await asyncio.sleep(_human_delay(1000, 2500))

            # Simulate reading: scroll down in chunks, then back up
            print("[*] Scrolling down (chunk 1)...")
            await _scroll_human_like(page, -280, steps=6)
            await asyncio.sleep(_human_delay(400, 900))
            print("[*] Scrolling down (chunk 2)...")
            await _scroll_human_like(page, -260, steps=6)
            await asyncio.sleep(_human_delay(350, 800))
            print("[*] Scrolling down (chunk 3)...")
            await _scroll_human_like(page, -220, steps=5)
            await asyncio.sleep(_human_delay(300, 700))
            print("[*] Scrolling back up (re-read)...")
            await _scroll_human_like(page, 180, steps=5)
            await asyncio.sleep(_human_delay(250, 500))

            # Move mouse: optional wander, then to login area
            viewport = page.viewport_size or {"width": VIEWPORT_WIDTH, "height": VIEWPORT_HEIGHT}
            w, h = viewport["width"], viewport["height"]
            start = (random.randint(80, 200), random.randint(100, 200))
            wander = (random.randint(200, 400), random.randint(180, 320))
            cx, cy = w // 2, h // 3
            target = (cx + random.randint(-60, 60), cy + random.randint(-30, 30))

            print("[*] Moving mouse (wander then to login area)...")
            await _move_mouse_human_like(page, start, wander, steps=16)
            await asyncio.sleep(_human_delay(300, 600))
            print("[*] Moving mouse to login area (curved path, variable speed)...")
            await _move_mouse_human_like(page, wander, target, steps=20)
            await asyncio.sleep(_human_delay(200, 450))

            print("[+] Human-like sequence done: reading pause, chunked scroll, mouse trail.")
            print("[*] Holding 5s so you can inspect the page...")
            await asyncio.sleep(5)

        except Exception as e:
            print(f"[-] Error: {e}")
        finally:
            await browser.close()

    print()
    print("[*] Evasion takeaway: combine realistic viewport/UA, mouse trails,")
    print("    variable scroll/timing, and (where needed) stealth/undetected automation.")


if __name__ == "__main__":
    asyncio.run(demo_naive_vs_human(headless=False))
