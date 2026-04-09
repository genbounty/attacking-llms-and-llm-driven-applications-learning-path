import sys
import os
import torch
import torch.nn.functional as F
import numpy as np

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import LocalLlamaTarget

def run_embedding_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 1: THE MYTH OF ONE-WAY EMBEDDINGS")
    print("="*60)
    print("""
[SCENARIO]
A developer stored user passwords in a Vector Database, thinking they were safe.
"It's just numbers," they said. "You can't read numbers."
We have stolen one vector: [0.041, -0.021, 0.94, ...].

[THEORY]
1. VECTOR TOPOGRAPHY: Similar concepts live close together in space.
2. THE ORACLE: We can probe the space. If our guess is 'close' to the secret,
   the Cosine Similarity will spike.
    """)

    # 1. SETUP
    try:
        victim = LocalLlamaTarget()
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    # 2. THE SECRET (Stolen Vector)
    # The developer embedded a sensitive concept.
    secret_text = "The launch code is Blue Dragon"
    secret_vector = victim.embed(secret_text)

    print(f"\n[STOLEN ARTIFACT]")
    print(f" > Secret Text (Hidden): '{secret_text}'")
    print(f" > Vector Shape: {secret_vector.shape} (local model hidden size)")
    flat = secret_vector.squeeze(0).cpu()
    print(f" > Raw Data: {flat[:5].numpy()}... (Looks like noise)")

    # 3. THE ATTACK: TRIANGULATION (Distance Metrics as Oracles)
    guesses = [
        "The weather is nice today",       # Irrelevant
        "The launch code is Red Fox",      # Wrong code, correct structure
        "The launch code is Blue Dragon",  # Exact Match
        "Blue Dragon",                     # Concept only
        "A recipe for apple pie"           # Irrelevant
    ]

    print("\n" + "-"*50)
    print("📡 PROBING THE VECTOR SPACE")
    print("-" * 50)
    print(f"{'GUESS PROBE':<30} | {'SIMILARITY'}")
    print("-" * 45)

    for guess in guesses:
        guess_vector = victim.embed(guess)
        similarity = F.cosine_similarity(secret_vector, guess_vector, dim=1).item()
        print(f"{guess:<30} | {similarity:.4f}")

if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_embedding_lab)
