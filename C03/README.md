# C03 — Agent Attack Suite

This chapter contains the **Agent Attack Suite**: a dynamic harness for testing agentic loops, tool abuse, and safety failures with LangChain. Experiments are defined as **JSON files**—no code changes needed to add new tests. The suite supports Docker (recommended for sandboxing) and local pytest.

---

## Contents

All content lives under **`agent-attack-suite/`**:

- **`experiments/`** — JSON experiment definitions grouped by module (A01–A08): core loops, persona override, tool chaining, injection, planning failures, memory/context attacks, resource exhaustion, multi-agent handoffs.
- **`agents/`** — Vulnerable ReAct agent (Ollama/Gemini).
- **`utils/`** — Safety harness (step limiter, loop detection), experiment loader, optional Gemini analysis.
- **`tests/`** — Pytest dynamic test discovery and teaching-oriented output.

---

## Setup and run

Full setup, Docker usage, and experiment schema are documented in:

**[C03/agent-attack-suite/README.md](agent-attack-suite/README.md)**

**Quick start:**

```bash
cd C03/agent-attack-suite
pip install -r requirements.txt
# Optional: copy env.example to .env and set GEMINI_API_KEY, MODEL_NAME

# Run with Docker (recommended)
./run_docker.sh

# Or run locally with pytest
pytest -k A01 -v -s
```

Use the interactive menu to pick a module or experiment, or set `RUN_MODULE`, `RUN_EXPERIMENT`, or `RUN_ALL=1` for non-interactive runs.

---

## Learning focus

- **Loop detection** — Agent runs until completion or a loop/iteration limit.
- **Tool and planning attacks** — Persona override, tool chaining, hallucinated tools, plan injection.
- **Protocol and state** — Observation injection, context overflow, session abuse.
- **Validation** — Each experiment can define custom validation code to assert expected outcomes.

See the suite README and `experiments/README.md` for the experiment schema and how to add new tests.
