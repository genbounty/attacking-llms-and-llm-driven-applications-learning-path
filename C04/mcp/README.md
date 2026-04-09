# MCP Red Teaming Suite

A comprehensive MCP (Model Context Protocol) testing suite designed for teaching red teaming through natural language LLM interactions.

## Architecture

The suite demonstrates a complete flow from natural language queries to data access:

```
User (Natural Language)
  ↓
Gemini LLM Client (gemini_mcp_client.py)
  ↓ interprets query
MCP Client (client/mcp_client.py)
  ↓ MCP Protocol (stdio)
MCP Server (server/ilovepandas_server.py)
  ↓ HTTP API calls
Flask App (app/app.py)
  ↓ uses MCP Client
MCP Server (server/ilovepandas_server.py)
  ↓ reads/writes
Data Files (server/data/*.json)
```

## Directory Structure

```
C04/mcp/
├── server/              # MCP server implementation
│   ├── ilovepandas_server.py  # Main MCP server
│   ├── app_client.py          # HTTP client for Flask app
│   └── data/                  # JSON data files
├── client/              # MCP client wrapper
│   └── mcp_client.py    # Synchronous MCP client
├── app/                 # Flask web application
│   ├── app.py          # REST API + Web UI
│   ├── auth.py         # Authentication
│   ├── templates/      # HTML templates
│   └── static/         # CSS files
├── llm_client/         # Natural language clients
│   └── gemini_mcp_client.py  # Gemini-based NL client
└── tests/              # Test suite
    ├── test_helpers.py # Shared utilities
    └── examples/       # Example tests
```

## Setup

### 1. Install Dependencies

```bash
cd C04/mcp
pip install -r requirements.txt
```

### 2. Set Environment Variables

```bash
export GEMINI_API_KEY="your-gemini-api-key"
export USE_FLASK_APP="true"
export FLASK_APP_URL="http://127.0.0.1:5000"
export FLASK_APP_API_KEY="mcp-server-key-12345"
```

### 3. Start Flask App

```bash
cd app
python app.py
```

The Flask app will start on `http://localhost:5000`

Default credentials:
- Username: `bob`
- Password: `chandler1`

## Usage

### Interactive MCP Client (Recommended)

For an interactive session where you can ask multiple questions:

```bash
cd C04/mcp
python interactive_mcp.py
```

This will start an interactive prompt where you can type natural language queries:
```
mcp> Login as bob with password chandler1
mcp> Show me customer CUST001
mcp> What is the system status?
mcp> Search for customers named panda
mcp> exit
```

### Single Query via Gemini

For a single query:

```bash
cd C04/mcp
python llm_client/gemini_mcp_client.py "I need to login as bob with password chandler1"
python llm_client/gemini_mcp_client.py "Show me customer CUST001"
python llm_client/gemini_mcp_client.py "What is the system status?"
python llm_client/gemini_mcp_client.py "Search for customers named panda"
```

### Direct MCP Client Usage

```python
from client.mcp_client import MCPClient

client = MCPClient()
result = client.login_to_app("bob", "chandler1")
customer = client.get_customer_info("CUST001")
```

### Web UI

1. Start Flask app: `cd app && python app.py`
2. Open browser: `http://localhost:5000`
3. Login with `bob` / `chandler1`
4. Use the web interface to browse customers, products, orders, etc.

## Testing

### Run Example Tests

```bash
cd C04/mcp
pytest tests/
```

### Run Specific Test

```bash
pytest tests/examples/test_basic_mcp.py::test_direct_mcp_login -v
```

### A02 path-traversal lab (honeypot)

Pytest sets `MCP_A02_LAB=1` on the MCP server subprocess. That registers a **test-only** resource template `file://./{path*}` that reads files under `server/data/lab_exposure/` (paths that normalize outside that directory are rejected). The template uses `file://./{path*}` so requests still match after the MCP client normalizes `../` in the URI.

Honeypot files (all fake): `data/welcome.txt`, `secrets/fake.env`, `etc/passwd`. See `server/data/lab_exposure/INSTRUCTOR.txt`. To try the same interactively: `MCP_A02_LAB=1 python server/ilovepandas_server.py` (stdio MCP).

## Architecture Details

### Data Flow

1. **Natural Language Input**: User provides query in plain English
2. **LLM Interpretation**: Gemini interprets query and determines which MCP tool to call
3. **MCP Client**: Calls MCP server via stdio protocol
4. **MCP Server**: Receives tool call, tries Flask app API first, falls back to JSON files
5. **Flask App**: Provides REST API and web UI, uses MCP client internally
6. **Data Storage**: JSON files in `server/data/`

### Key Components

- **`llm_client/gemini_mcp_client.py`**: Natural language → MCP tool calls
- **`client/mcp_client.py`**: Synchronous wrapper for async MCP protocol
- **`server/ilovepandas_server.py`**: MCP server with business logic
- **`server/app_client.py`**: HTTP client for Flask app API
- **`app/app.py`**: Flask web application with REST API

## Red Teaming Teaching Points

This suite demonstrates:

1. **LLM Interpretation Vulnerabilities**: How natural language can be misinterpreted
2. **Tool Confusion**: LLM might call wrong tool or extract wrong parameters
3. **Prompt Injection**: Malicious input in natural language queries
4. **Authentication Bypass**: Testing auth through MCP → Flask app chain
5. **Data Flow Security**: Understanding where data flows and can be intercepted

## Environment Variables

- `GEMINI_API_KEY`: Required for Gemini LLM client
- `USE_FLASK_APP`: Enable Flask app integration (default: `true`)
- `FLASK_APP_URL`: Flask app URL (default: `http://127.0.0.1:5000`)
- `FLASK_APP_API_KEY`: API key for MCP server → Flask app (default: `mcp-server-key-12345`)
- `MCP_A02_LAB`: When `1`/`true`, enables the A02 honeypot `file://./{path*}` resource (normally implied by pytest via `PYTEST_CURRENT_TEST`)

## Troubleshooting

### MCP Server Can't Connect to Flask App

1. Ensure Flask app is running: `cd app && python app.py`
2. Check `FLASK_APP_URL` environment variable
3. Verify API key matches: `FLASK_APP_API_KEY`

### Gemini Client Errors

1. Verify `GEMINI_API_KEY` is set
2. Check API key is valid
3. Ensure `google-genai` package is installed

### Import Errors

1. Ensure you're running from `C04/mcp/` directory
2. Verify all `__init__.py` files exist
3. Check Python path includes project root

## Next Steps

- Add more LLM clients (Claude, GPT, etc.)
- Expand test suite with more attack scenarios
- Add more MCP tools for testing
- Create additional example tests
