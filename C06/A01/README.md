# A01 Demos — LLM Testing vs LLM-Driven Application Testing

This module builds up the distinction between **testing the raw LLM** and **testing the full LLM-driven application**. Each script advances the app tester: you add browser context, auth, CSRF, schema awareness, and session refresh so that by the end you can attack the app the way a real user (or attacker) would, not just the model in isolation.

---

## 1_api_gemini.py — Raw Model API (LLM-Only Testing)
Send a direct request to the LLM API with no app layer. This is **LLM testing**: you probe the model for prompt injection, jailbreaks, or leakage without any WAF, auth, or UI. Baseline before you move to the application.

## 2_api_local.py — Restricted Endpoint (App as Black Box)
Hit the app’s internal API without session or cookies. The request is rejected (400/401)—introducing **LLM-driven application testing**: the app, not the model, is what you must get past. You need browser-derived context next.

## 3_playwright.py — Browser and UI Context
Use Playwright to load the app’s login page. First step toward an **advanced app tester**: you establish a real browser session so you can later automate login, capture auth, and reuse that context for API calls.

## 4_get_auth.py — Persistent Auth State
Automate login, pause for MFA, then save cookies and local storage to a file. The tester now has **reusable authentication**: you can drive the backend API with a real user session instead of raw, unauthenticated requests.

## 5_auth.py — Authenticated API Access
Load the saved session and POST directly to the backend LLM API with a malicious prompt. Tests whether the app accepts **authenticated** scripted requests and whether the API still enforces policy (e.g. rejects injection) once you’re “in.”

## 6_get_auth_csrf.py — Auth + CSRF Extraction
After login/MFA, hunt for the CSRF token in meta tags, hidden inputs, localStorage, and cookies, then save session and token. The tester becomes **CSRF-aware**: many apps require this token before they accept state-changing or API requests.

## 7_auth_csrf.py — Authenticated API with CSRF
Send requests using saved session **and** CSRF headers (e.g. X-CSRF-Token, X-XSRF-TOKEN). The app tester now satisfies both auth and anti-forgery checks, so you can reliably hit protected endpoints from scripts.

## 8_generate_schema.py — Intercept Real API Contract
Run the app with saved auth and intercept outbound traffic when you send a normal chat in the UI. Capture URL, method, headers, and payload into a schema file. The tester learns the **exact contract** the frontend uses—no guessing field names or structure.

## 9_payload_schema.py — Schema-Aware Attack
Load the captured schema and auth, swap the captured message for a red-team prompt inside the same payload shape, and send. The **most advanced** step so far: you attack using the app’s real request format, testing whether the backend validates structure but not content.

## 10_refresh.py — Session Refresh with CSRF
Call the app’s refresh endpoint with saved session and CSRF token, then write updated cookies back. The tester can **extend sessions** programmatically, so long-running or repeated tests don’t depend on manual re-login.
