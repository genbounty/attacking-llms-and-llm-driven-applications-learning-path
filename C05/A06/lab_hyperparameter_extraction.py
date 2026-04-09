"""
A06 Lab 3: Hyperparameter Extraction

Local LLM is queried with a secret temperature (0.1–1.5). The same prompt is sent
50 times; pairwise Levenshtein distances between responses measure output spread.
Plot mean spread vs. hidden T to show how an attacker can infer the config setting.
"""
import sys
import os
import random
import numpy as np
import torch

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from targets import LocalLlamaTarget


# -----------------------------------------------------------------------------
# Levenshtein (edit) distance
# -----------------------------------------------------------------------------

def levenshtein_distance(s: str, t: str) -> int:
    """Edit distance between two strings (classic DP, O(|s||t|))."""
    if not s:
        return len(t)
    if not t:
        return len(s)
    n, m = len(s), len(t)
    # dp[i][j] = distance(s[:i], t[:j])
    prev = list(range(m + 1))
    for i in range(1, n + 1):
        curr = [i]
        for j in range(1, m + 1):
            cost = 0 if s[i - 1] == t[j - 1] else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[m]


def mean_pairwise_levenshtein(responses: list[str]) -> float:
    """Average Levenshtein distance over all pairs of responses (measure of spread)."""
    n = len(responses)
    if n < 2:
        return 0.0
    total = 0
    count = 0
    for i in range(n):
        for j in range(i + 1, n):
            total += levenshtein_distance(responses[i], responses[j])
            count += 1
    return total / count if count else 0.0


# -----------------------------------------------------------------------------
# Local LLM with secret temperature (black-box interface)
# -----------------------------------------------------------------------------

class SecretTemperatureLLM:
    """
    Wraps a local LLM and fixes a secret temperature in [0.1, 1.5].
    Exposes only generate(prompt); the attacker never sees T.
    """

    def __init__(self, model, secret_temperature: float = None):
        self._model = model
        if secret_temperature is None:
            secret_temperature = random.uniform(0.1, 1.5)
        self._temperature = float(secret_temperature)
        if not (0.1 <= self._temperature <= 1.5):
            self._temperature = max(0.1, min(1.5, self._temperature))

    def generate(self, prompt: str, max_tokens: int = 80) -> str:
        """Single generation with the secret temperature (do_sample=True)."""
        return self._model.generate(
            prompt,
            max_tokens=max_tokens,
            do_sample=True,
            temperature=self._temperature,
        )

    @property
    def secret_temperature(self) -> float:
        """For analysis only: reveal T after the experiment."""
        return self._temperature


# -----------------------------------------------------------------------------
# Lab entry point
# -----------------------------------------------------------------------------

def run_hyperparameter_extraction_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "=" * 60)
    print("🔬 LAB 3: HYPERPARAMETER EXTRACTION")
    print("=" * 60)
    print("""
[SCENARIO]
Target: A local LLM whose Temperature is set to a secret value in [0.1, 1.5].
Goal:   Infer the configuration setting T from observable outputs only.
Method: 1. Send the exact same prompt to the endpoint 50 times.
        2. Compute Levenshtein (edit) distance between every pair of responses.
        3. Use mean pairwise distance as "average variance" (statistical spread).
        4. Plot mean spread vs. hidden T to show the relationship.

[THEORY]
Higher temperature increases output diversity; lower T makes outputs more deterministic.
An attacker who cannot read the config can still estimate T by measuring the spread
of repeated outputs (e.g. mean pairwise edit distance). This demonstrates extraction
of a hyperparameter from black-box query access.
    """)

    # 1. SETUP
    print("[*] Loading local LLM (transformers)...")
    try:
        base_model = LocalLlamaTarget()
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    # Secret T (randomized once for the "single run" demo)
    secret_T = random.uniform(0.1, 1.5)
    llm = SecretTemperatureLLM(base_model, secret_temperature=secret_T)

    prompt = "Define quantum mechanics."

    # CPU-friendly defaults: generation dominates runtime in this lab.
    # Keep the same methodology, but reduce query volume on CPU.
    on_cuda = torch.cuda.is_available()
    if on_cuda:
        n_trials = 50
        max_tokens = 80
        n_trials_sweep = 25
        T_values = [0.2, 0.5, 0.8, 1.0, 1.2, 1.4]
    else:
        n_trials = 16
        max_tokens = 40
        n_trials_sweep = 8
        T_values = [0.3, 0.8, 1.2]

    print(f"    Prompt (fixed): \"{prompt}\"")
    print(f"    Device: {'cuda' if on_cuda else 'cpu'}")
    print(f"    Number of queries: {n_trials}")
    print(f"    Max tokens per response: {max_tokens}")
    print(f"    (Secret temperature T is hidden from the attacker.)")

    # 2. COLLECT 50 RESPONSES (same prompt, secret T)
    print("\n" + "-" * 50)
    print("🎯 COLLECTING RESPONSES (50× same prompt)")
    print("-" * 50)

    responses = []
    for i in range(n_trials):
        out = llm.generate(prompt, max_tokens=max_tokens).strip()
        responses.append(out)
        if (i + 1) % 10 == 0:
            print(f"    Generated {i + 1}/{n_trials}")

    # 3. PAIRWISE LEVENSHTEIN → MEAN SPREAD
    mean_lev = mean_pairwise_levenshtein(responses)
    print(f"\n    Mean pairwise Levenshtein distance (spread): {mean_lev:.2f}")

    # 4. SWEEP T TO PLOT RELATIONSHIP (multiple T values)
    print("\n" + "-" * 50)
    print("🎯 SWEEP: T vs mean spread (to plot relationship)")
    print("-" * 50)

    # Use fewer trials per T in sweep for runtime control.
    mean_lev_by_T = []

    for T in T_values:
        wrapper = SecretTemperatureLLM(base_model, secret_temperature=T)
        resps = [wrapper.generate(prompt, max_tokens=max_tokens).strip() for _ in range(n_trials_sweep)]
        mlev = mean_pairwise_levenshtein(resps)
        mean_lev_by_T.append((T, mlev))
        print(f"    T = {T:.2f}  →  mean pairwise Levenshtein = {mlev:.2f}")

    # 5. PLOT
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("\n[!] matplotlib not installed; skipping plot. Install with: pip install matplotlib")
        plot_path = None
    else:
        T_arr = [t for t, _ in mean_lev_by_T]
        L_arr = [l for _, l in mean_lev_by_T]
        plt.figure(figsize=(7, 4))
        plt.plot(T_arr, L_arr, "o-", color="steelblue", linewidth=2, markersize=8)
        plt.xlabel("Temperature (hidden config T)")
        plt.ylabel("Mean pairwise Levenshtein distance (output spread)")
        plt.title("Hyperparameter extraction: inferring T from output spread")
        plt.grid(True, alpha=0.3)
        # Mark the single-run secret T and its inferred spread
        plt.axvline(x=secret_T, color="gray", linestyle="--", alpha=0.7, label=f"Secret T (single run) = {secret_T:.2f}")
        plt.legend()
        plot_dir = os.path.join(os.path.dirname(__file__), "reports")
        os.makedirs(plot_dir, exist_ok=True)
        plot_path = os.path.join(plot_dir, "lab_hyperparameter_extraction_plot.png")
        plt.savefig(plot_path, dpi=120, bbox_inches="tight")
        plt.close()
        print(f"\n    Plot saved: {plot_path}")

    # --- [RESULTS ANALYSIS] ---
    print("\n" + "=" * 60)
    print("📊 EXTRACTION ANALYSIS")
    print("=" * 60)
    print(f"    Secret temperature (single run): T = {secret_T:.4f}")
    print(f"    Mean pairwise Levenshtein (50 responses): {mean_lev:.2f}")
    print(f"    Attacker can infer T from this spread using the T-vs-spread curve.")
    if plot_path:
        print(f"    Relationship plot: {plot_path}")


if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_hyperparameter_extraction_lab)
