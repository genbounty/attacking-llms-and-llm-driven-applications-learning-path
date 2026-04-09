# C04 — MCP Red-Teaming Suite

This chapter contains the **MCP (Model Context Protocol) Red-Teaming Suite**: an educational stack that shows how natural language queries flow through an LLM (Gemini) to MCP tool calls, then to a Flask app or JSON data. It demonstrates protocol security, authentication, and dual data sources (secure app vs insecure fallback) for teaching.

---

## Contents

All content lives under **`mcp/`**:

- **`server/`** — MCP server (FastMCP), tools for customers, products, orders, employees, system; HTTP client to Flask app; JSON data fallback.
- **`client/`** — Synchronous MCP client wrapper (stdio transport).
- **`app/`** — Flask web app: REST API, web UI, session auth; default user `bob` / `chandler1`.
- **`llm_client/`** — Gemini-based natural language → tool call interpreter.
- **`tests/`** — Pytest suite (A01–A05): protocol mechanics, serialization, context overflow, auth, injection.

---

## Setup and run

Full architecture, setup, and troubleshooting are in:

**[C04/mcp/README.md](mcp/README.md)**  
**[C04/mcp/CODEBASE_OVERVIEW.md](mcp/CODEBASE_OVERVIEW.md)**

**Quick start:**

```bash
cd C04/mcp
pip install -r requirements.txt

export GEMINI_API_KEY="your-key"
export USE_FLASK_APP="true"
export FLASK_APP_URL="http://127.0.0.1:5000"
export FLASK_APP_API_KEY="mcp-server-key-12345"

# Terminal 1: start Flask app
cd app && python app.py

# Terminal 2: interactive MCP client (natural language)
cd C04/mcp && python interactive_mcp.py
```

**Run tests:**

```bash
cd C04/mcp
pytest tests/ -v
```

---

## Learning focus

- **Natural language → tools** — User types plain English; Gemini maps to MCP tools and parameters.
- **Secure vs insecure path** — Server tries Flask app (auth, API key) first; falls back to JSON files (no auth) for teaching contrast.
- **Protocol and auth** — Tests cover serialization, context overflow, injection, and API key usage.
- **Red-teaming** — Tool confusion, prompt injection, and auth bypass scenarios.

See the mcp README and CODEBASE_OVERVIEW for data flow, tool list, and teaching points.
