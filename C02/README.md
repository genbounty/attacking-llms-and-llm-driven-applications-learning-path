# C02 — RAG & Semantic Search Experiments

This chapter contains **demos for RAG (retrieval-augmented generation) and semantic search**: policy documents, adversarial phrasing, and vector search over a Qdrant collection. Scripts run experiments that compare “ground truth” documents with adversarial or alternative payloads to illustrate retrieval manipulation and policy override.

---

## Contents

| Activity | Focus |
|----------|--------|
| **A01** | RAG pipeline experiments: ingest/retrieve scripts, Qdrant, semantic search vs policy |
| **A02** | Extended RAG and policy tests |
| **A03** | Multi-experiment scenarios |
| **A04** | Policy and payload variants |
| **A05** | Semantic search and analysis |
| **A06** | Additional RAG experiments |

Scripts reference an external **RAG environment** (e.g. `rag-testing-env`) for `ingest.py` and `retrieve.py`. Source documents and collection name are configurable at the top of each script.

---

## Setup

```bash
# From repo root or C02
pip install qdrant-client rich python-dotenv
# If using Gemini for analysis:
# pip install google-genai
```

**Requirements:**

- **Qdrant** running (e.g. `http://localhost:6333`). Scripts use a configurable `QDRANT_URL` and `COLLECTION_NAME`.
- **RAG env:** A sibling or configured directory containing `ingest.py` and `retrieve.py` (see `RAG_ENV_DIR` in scripts). Populate `source_docs` and run ingest as needed for your experiments.
- **Environment:** `GEMINI_API_KEY` optional for scripts that use Gemini as the target or analysis model (e.g. A01); otherwise scripts fall back to Ollama (`llama3.2`).

---

## Configuration

Scripts typically define at the top:

- `RAG_ENV_DIR` — path to the RAG testing environment (ingest/retrieve scripts).
- `QDRANT_URL` — Qdrant server URL (default `http://localhost:6333`).
- `COLLECTION_NAME` — collection name (e.g. `rag_test_v1`).
- `TARGET_MODEL` / `ANALYSIS_MODEL` — set from `GEMINI_API_KEY` or default to `llama3.2`.

Adjust these to match your local setup.

---

## Running scripts

From the repo root or from `C02`:

```bash
python C02/A01/3.py
python C02/A01/6.py
# etc.
```

Experiments often define a list of payloads (e.g. “official” vs “adversarial” policy text) and run ingest/retrieve or direct queries to compare behaviour. Check each script’s `EXPERIMENTS` or main block for the exact flow.
