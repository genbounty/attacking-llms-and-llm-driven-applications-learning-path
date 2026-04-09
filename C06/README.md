# C06 — LLM-Driven Application Testing

This chapter covers **testing the full LLM-driven application** (not just the raw model): browser context, authentication, CSRF, API schema capture, and component discovery. It builds from “hit the API with no context” to “authenticated, schema-aware, session-refreshing attacker.”

---

## Contents

| Activity | Focus |
|----------|--------|
| **A01** | Step-by-step app tester: raw API → restricted endpoint → Playwright → auth → CSRF → schema capture → schema-aware attack → session refresh. Scripts `1_api_gemini.py` through `10_refresh.py`. |
| **A02** | Rate limiting and tenacity (retry on 429), burst limits, human simulation. |
| **A03** | Rate limiting and bypass patterns. |
| **A04_component_discovery** | Black-box component discovery: login, capture session + CSRF, discover LLM endpoint and payload shape, optional Gemini-generated payload module, send payloads with throttling and evasion. |

---

## Setup

**A01, A02, A03:**

```bash
pip install playwright python-dotenv
playwright install chromium
# Optional: google-genai for scripts that call Gemini
```

**A04_component_discovery:**

- Same as above, plus optional `google-genai` for `generate-payload-module`, and optional `tenacity`, `playwright-stealth` (see A04 README).
- Create a `.env` in `C06/` with `APP_URL`, `API_URL`, optional `GEMINI_API_KEY`, `COMPONENT`, `REFRESH_URL`, `PROXY_LIST`.

---

## Running A01 (recommended order)

From repo root or `C06`:

```bash
cd C06/A01
python 1_api_gemini.py    # Raw LLM
python 2_api_local.py     # App rejects unauthenticated
python 3_playwright.py    # Browser context
python 4_get_auth.py      # Login, save session (MFA if needed)
python 5_auth.py          # Authenticated API attack
python 6_get_auth_csrf.py # Capture CSRF
python 7_auth_csrf.py     # Auth + CSRF
python 8_generate_schema.py # Intercept real request, save schema
python 9_payload_schema.py  # Schema-aware attack (set intercepted_text if needed)
python 10_refresh.py     # Session refresh
```

Detailed description of each step: **[C06/A01/README.md](A01/README.md)**.

---

## Running A04_component_discovery

From `C06` (so `.env` and the package are in scope):

```bash
cd C06
python -m A04_component_discovery run
# Or: login, discover, generate-payload-module, refresh, send-payloads
```

Full command reference and state files: **[C06/A04_component_discovery/README.md](A04_component_discovery/README.md)**.

---

## Notes

- **9_payload_schema.py:** Set `intercepted_text` to the message you actually sent when capturing the schema in step 8, or the replacement with the red-team prompt may not apply.
- **Session refresh:** Some apps require token refresh (e.g. every 14 minutes); use `refresh` or `refresh-interval` as described in A04 README.
- **Target app:** Scripts assume a local or configured app (e.g. `LOCAL_API_URL`, `APP_URL`). Point these at your target for the course.
