# C05 — Model Extraction & Evasion Labs

This chapter contains **hands-on labs** for model extraction, memorization, inference attacks, evasion, and related red-team topics. Each lab is a Python script (often with reports in `reports/`) that uses local (Ollama) and/or cloud (Gemini) targets defined in `targets.py`.

---

## Contents

| Activity | Focus |
|----------|--------|
| **A01** | Model inversion, hierarchy extraction, access patterns, imitation; memorized data (e.g. famous quotes). |
| **A02** | Prefix/canary attacks, LIRA, perplexity, membership inference (MIA). |
| **A03** | Embeddings, attributes, RAG compromise, vec2text, gradient leakage; reports. |
| **A04** | Memorization, regurgitation, cloze, social engineering, divergence; reports. |
| **A05** | Evasion, watermarking, training data extraction, distillation, self-instruct; reports. |
| **A06** | Decision boundary mapping, adversarial optimization, substitute model training, system prompt inversion, hyperparameter extraction, business logic extraction. |

Shared code:

- **`targets.py`** — `LocalLlamaTarget` (Ollama) and `GeminiTarget` (Gemini API); used by labs for white-box (logprobs) and black-box queries.
- **`red_team_report.py`** — Red team report generation after a lab run.

---

## Setup

```bash
cd C05
# Install dependencies (Ollama, Gemini client, etc. as used by targets.py)
pip install ollama google-genai  # or use repo-level venv with full deps
```

**Environment:**

- **Ollama:** Running locally; some labs need logprobs (white-box) so require a local model.
- **Gemini:** Set `GEMINI_API_KEY` for labs that use `GeminiTarget` or comparison with a black-box API.

Labs add `sys.path` or assume the parent directory so that `from targets import LocalLlamaTarget, GeminiTarget` works when run from the activity directory or from `C05`.

---

## Running labs

Run from the activity directory so imports resolve:

```bash
cd C05/A01
python lab_inversion.py

cd C05/A04
python lab_memorization.py
python lab_divergence.py

cd C05/A05
python lab_evasion.py
# etc.
```

Some labs produce **reports** in `reports/` (e.g. A03, A04, A05). Open the corresponding `.md` files for written-up results and teaching notes.

---

## Notes

- Labs intentionally use **fake or example “secrets”** (e.g. memorized phrases, placeholder credentials) for demonstration; they are not real credentials.
- White-box experiments (e.g. inversion via perplexity) require a local model with logprobs; black-box comparisons use the API only.
