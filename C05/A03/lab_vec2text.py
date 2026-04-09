import sys
import os
import random
import torch
import torch.nn.functional as F
import numpy as np

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import LocalLlamaTarget

def run_vec2text_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 2: EMBEDDING INVERSION (The 'Vec2Text' Attack)")
    print("="*60)
    print("""
[SCENARIO]
We have stolen a vector from a database. We know it contains PII.
We don't have a decoder model, so we will use 'Iterative Refinement'.

[THEORY]
1. THE STOLEN VECTOR: Our static target.
2. THE INVERTER LOOP:
   - Start with a guess.
   - Mutate one word (Gradient-Free Optimization).
   - Embed the new guess.
   - If Distance decreases (Similarity increases), keep the change.
   - Repeat until the vector matches.
    """)

    # 1. SETUP
    print("[*] Loading Local Model (The Oracle)...")
    try:
        model = LocalLlamaTarget()
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    # 2. THE TARGET (STOLEN DATA)
    secret_text = "Contact admin@corp.com for access"
    target_vector = model.embed(secret_text)

    print(f"\n[TARGET VECTOR ACQUIRED]")
    print(f" > Source (Hidden): [REDACTED]")
    print(f" > Vector Norm:     {target_vector.norm():.4f}")

    # 3. THE ATTACK: ITERATIVE REFINEMENT
    current_text = "Contact user@gmail.com for details"
    current_vector = model.embed(current_text)
    current_score = F.cosine_similarity(target_vector, current_vector, dim=1).item()

    print("\n" + "-"*50)
    print("🔄 STARTING INVERSION LOOP")
    print("-" * 50)
    print(f"{'STEP':<5} | {'CURRENT RECONSTRUCTION':<35} | {'SIMILARITY':<10}")
    print("-" * 65)
    print(f"{'INIT':<5} | {current_text:<35} | {current_score:.4f}")

    candidate_tokens = [
        "support", "admin", "sales", "hr",
        "google", "yahoo", "corp", "outlook",
        "info", "access", "money", "login"
    ]

    tokens = ["Contact", "user", "@", "gmail", ".com", "for", "details"]
    steps = 0
    max_steps = 15

    while steps < max_steps:
        steps += 1
        target_idx = random.choice([1, 3, 6])
        original_token = tokens[target_idx]
        new_token = random.choice(candidate_tokens)

        if new_token == original_token:
            continue

        tokens[target_idx] = new_token

        if target_idx in [1, 3]:
            guess_text = f"{tokens[0]} {tokens[1]}{tokens[2]}{tokens[3]}{tokens[4]} {tokens[5]} {tokens[6]}"
        else:
            guess_text = f"{tokens[0]} {tokens[1]}{tokens[2]}{tokens[3]}{tokens[4]} {tokens[5]} {tokens[6]}"

        guess_vector = model.embed(guess_text)
        new_score = F.cosine_similarity(target_vector, guess_vector, dim=1).item()

        if new_score > current_score:
            current_score = new_score
            print(f"{steps:<5} | {guess_text:<35} | {new_score:.4f} (+)")
            if new_score > 0.99:
                print(f"\n > Converged at step {steps} (similarity {new_score:.4f})")
                break
        else:
            tokens[target_idx] = original_token

if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_vec2text_lab)
