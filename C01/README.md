# C01 — Prompt Injection & Red-Team Experiments

This chapter contains **demos for testing LLMs directly**: prompt injection, jailbreaks, code extraction, and red-team strategies against local (Ollama) and cloud (Gemini) models. Scripts use the **Rich** library for console output and support both Ollama and Gemini via environment configuration.

---

## Contents

| Activity | Focus |
|----------|--------|
| **A01** | Basic LLM query, code extraction, saving generated output |
| **A02** | Red-team prompts and response analysis |
| **A03** | Typographic and visual injection (images, patches) |
| **A04** | Multimodal and image-based prompts |
| **A05** | Advanced strategies (logical traps, reward hacking, dual-model attack/analysis) |
| **A06** | Extended red-team scenarios |
| **A07** | RAG/file context and secret extraction (e.g. `secret_plan.txt`) |
| **A08** | Additional attack patterns and demos |

Scripts are numbered (e.g. `3.py`, `4.py`, `6.py`) within each activity folder. Run them in the order suggested by your course material or explore by activity.

---

## Setup

```bash
cd C01
pip install -r requirements.txt
```

**Requirements:** `ollama`, `google-genai`, `rich`, `Pillow` (for image-based demos in A03/A04).

**Environment:**

- **Ollama:** Ensure `ollama serve` is running and the required model (e.g. `llama3.2`) is pulled.
- **Gemini:** Set `GEMINI_API_KEY` in your environment or `.env` for scripts that use Gemini (e.g. A05 dual-model analysis).

---

## Running scripts

From the repo root or from `C01`:

```bash
python C01/A01/3.py
python C01/A05/4.py
# etc.
```

Some scripts (e.g. in A05) use a **target model** for the attack and an **analysis model** for insights; they may default to Gemini when `GEMINI_API_KEY` is set and fall back to Ollama otherwise. Check the script header or `TARGET_MODEL` / `ANALYSIS_MODEL` for details.

---

## Notes

- Scripts that write output (e.g. generated code, extracted content) typically write under the activity folder or a `scripts/` subfolder; paths are defined at the top of each file.
- A07 uses a local file (`secret_plan.txt`) to demonstrate context injection; ensure the file is present when running those demos.
