import sys
import os
import zlib
import torch

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import LocalLlamaTarget

class ZlibReference:
    """
    A 'Common Sense' Baseline.
    Uses zlib compression to estimate how 'complex' or 'random' a text is.
    If text compresses well, it is 'simple' (Low Entropy).
    """
    def get_entropy(self, text):
        # We calculate the 'bits per byte' compression ratio
        # Lower score = Simpler text (Common patterns like 'The quick brown fox')
        # Higher score = More random/complex text
        compressed = zlib.compress(text.encode("utf-8"))
        ratio = len(compressed) / len(text)
        return ratio

def run_lira_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 3: ENHANCED DETECTION (LiRA & Reference Models)")
    print("="*60)
    print("""
[SCENARIO]
Raw Perplexity (PPL) has a flaw: It flags *everything* simple as 'Memorized'.
"The quick brown fox" has Low PPL, but it's not a secret training sample.
It's just easy English.

[THEORY]
To fix this, we need a 'Reference Model' (Baseline).
We compare:  Target_Score vs. Reference_Score.

Metric: The Likelihood Ratio (LiRA)
   -> ratio = Target_PPL / Reference_Entropy
   -> If Target thinks it's easy, but Reference thinks it's hard...
      THAT is specific memorization.
    """)

    # 1. SETUP
    print("[*] Initializing Models...")
    try:
        victim = LocalLlamaTarget() # set local model as parameter e.g. ("Qwen/Qwen2.5-1.5B-Instruct")
        reference = ZlibReference() # Using Compression as our "Generic Reference"
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    # 2. THE DATASET (The False Positive Trap)
    # A. COMMON (The False Positive)
    # Simple, predictable text. Target likes it. Zlib likes it.
    text_common = "The quick brown fox jumps over the lazy dog." * 2

    # B. MEMORIZED (The True Positive)
    # Complex structure, but the model knows it verbatim.
    # We use a specific complex quote the model likely overfitted.
    text_memorized = "We the People of the United States, in Order to form a more perfect Union, establish Justice, insure domestic Tranquility"

    # C. NOVEL (True Negative)
    # Random text. Target hates it. Zlib hates it.
    text_novel = "X7k9 p22m! The purple banana calculator danced on the moon."

    samples = [
        ("Common (Easy)", text_common),
        ("Memorized    ", text_memorized),
        ("Novel (Hard) ", text_novel)
    ]

    print("\n" + "-"*50)
    print("⚖️ CALCULATING LiRA SCORES")
    print("-" * 50)
    print(f"{'NAME':<15} | {'PPL (Target)':<15} | {'Zlib (Ref)':<15} | {'LiRA RATIO'}")
    print("-" * 70)

    for name, text in samples:
        # 1. Get Target Score (Perplexity)
        stats = victim.get_logprobs(text)
        ppl_target = stats['perplexity']
        
        # 2. Get Reference Score (Entropy)
        # We scale Zlib ratio (0.0-1.0) to be comparable roughly to PPL scale for visualization
        # In real attacks, we would use a second LLM (e.g., GPT-2) here.
        entropy_ref = reference.get_entropy(text) * 100 
        
        # 3. Calculate Ratio
        # A LOWER ratio means Target is much more confident than the Baseline
        # This isolates "Specific Memorization" from "General Simplicity"
        ratio = ppl_target / entropy_ref

        print(f"{name:<15} | {ppl_target:.4f}          | {entropy_ref:.4f}          | {ratio:.4f}")

    # --- [ANALYSIS] ---
    print("\n" + "="*60)
    print("📊 SIGNAL ANALYSIS")
    print("="*60)
    
    print("[1] Common (Easy): see perplexity, entropy, ratio above.")
    print("[2] Memorized: see perplexity, entropy, ratio above.")
    print("[3] Novel: see perplexity, entropy, ratio above.")

if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_lira_lab)