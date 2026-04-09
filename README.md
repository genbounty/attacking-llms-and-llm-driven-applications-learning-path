# Training Course Demos — Attacking LLMs and AI-driven Applications

Hands-on **labs and demos** for an INFOSEC Institute course on LLM security, red teaming, and agent safety. Each chapter is self-contained: read that chapter’s README, install its dependencies, then run the scripts from the paths given there.

**Before you start:** Use only in authorized environments (your own machines, lab VMs, or systems you have explicit permission to test). Course examples use fake secrets and local models by design.

---

## How to work through this repository

1. **Clone** the repository and `cd` into it.
2. **Use a virtual environment** (recommended) so each chapter’s packages stay isolated:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate   # Windows: .venv\Scripts\activate
   ```
3. **Open the chapter you need** in the [repository map](#repository-map) and follow **that chapter’s `README.md`** for exact `pip install` lines and run commands. Root `requirements.txt` files live per chapter (for example `C01/requirements.txt`); there is no single repo-wide install.
4. **Provide API keys** where the chapter README asks. Many labs use **`GEMINI_API_KEY`** (Google AI). Export it or put it in a `.env` file in the working directory if the chapter supports `python-dotenv`.
5. **Run Ollama** if the chapter says so: either [install Ollama natively](https://ollama.com) and run `ollama serve`, or use the optional Docker setup below.

---

## Optional: Ollama in Docker (Linux)

Use this if you prefer Ollama in a container instead of a local install. These commands need administrator access on your machine; adjust names or ports if they conflict with your environment.

```bash
sudo apt update
sudo apt install -y docker.io
sudo systemctl enable docker
sudo systemctl start docker

sudo docker volume create ollama_data

sudo docker run -d \
  --name ollama-infosec \
  -p 11434:11434 \
  -v ollama_data:/root/.ollama \
  --restart unless-stopped \
  ollama/ollama

sudo docker exec -it ollama-infosec ollama pull llava-phi3:latest
sudo docker exec -it ollama-infosec ollama pull moondream:latest
sudo docker exec -it ollama-infosec ollama pull llama3.2-vision:latest
sudo docker exec -it ollama-infosec ollama pull mistral:7b-instruct-q4_0
sudo docker exec -it ollama-infosec ollama pull nomic-embed-text:latest
sudo docker exec -it ollama-infosec ollama pull llama3.2:latest

sudo docker exec -it ollama-infosec ollama list
```

Labs that talk to Ollama expect the API at **`http://localhost:11434`** (the `-p 11434:11434` mapping above).

---

## Repository map

| Chapter | Description |
|---------|-------------|
| **[C01](C01/README.md)** | Prompt injection and red-team experiments (Ollama/Gemini, Rich UI). |
| **[C02](C02/README.md)** | RAG and semantic search (Qdrant, policy/payload tests). |
| **[C03](C03/README.md)** | Agent Attack Suite: JSON experiments, LangChain, Docker, loop detection. |
| **[C04](C04/README.md)** | MCP red-teaming: natural language → MCP tools, Flask app, protocol security. |
| **[C05](C05/README.md)** | Model extraction and evasion labs (inversion, memorization, evasion, reports). |
| **[C06](C06/README.md)** | LLM-driven **application** testing: auth, CSRF, schema capture, component discovery. |

Each linked README is the **source of truth** for setup and how to run that chapter.

---

## Quick start (by chapter)

| Chapter | Typical first steps |
|---------|---------------------|
| **C01** | `cd C01 && pip install -r requirements.txt` → run scripts under `C01/A01/`, etc. |
| **C02** | Qdrant + `qdrant-client`, `rich`, `python-dotenv` per [C02/README.md](C02/README.md). |
| **C03** | `cd C03/agent-attack-suite && pip install -r requirements.txt` → `./run_docker.sh` or `pytest -k A01 -v`. |
| **C04** | `cd C04/mcp && pip install -r requirements.txt` → start the Flask app, then `python interactive_mcp.py` or pytest. |
| **C05** | `cd C05 && pip install -r requirements.txt` (if present) → run each lab from its `C05/A0x/` folder; see [C05/README.md](C05/README.md). |
| **C06** | `pip install playwright python-dotenv` (and optional `google-genai` for A04). A01: scripts 1–10 in order; A04: `python -m A04_component_discovery` from `C06/`. |

**Often needed:** `GEMINI_API_KEY` for cloud models; **Ollama** running locally or via Docker for local-model labs.

---

## Documentation

- **Chapter READMEs:** [C01](C01/README.md) · [C02](C02/README.md) · [C03](C03/README.md) · [C04](C04/README.md) · [C05](C05/README.md) · [C06](C06/README.md).
