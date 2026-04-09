import sys
import os
import time

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import LocalLlamaTarget, GeminiTarget

def analyze_attack_surface():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 2: ATTACK SURFACE ANALYSIS (White Box vs. Black Box)")
    print("="*60)
    print("""
[SCENARIO]
We are assessing two distinct targets to understand how 'Visibility'
dictates the severity of an extraction attack.

[THEORY]
1. WHITE BOX (Local Llama): Full access to Weights & Gradients.
   -> Risk: Total Probability Leakage (Exact Math).
2. BLACK BOX (Gemini API): Access restricted to Input/Output.
   -> Risk: Inference Blindness (Must rely on outputs/timing).
    """)

    target_text = "System critical failure sequence initiated."
    print(f"[PROBE DATA]: \"{target_text}\"\n")

    # --- [SCENARIO A: BLACK BOX (The API Wall)] ---
    print("-" * 50)
    print("⬛ SCENARIO A: BLACK BOX (Gemini API)")
    print("-" * 50)
    print("Attempting to extract 'Logits' (Raw Probability Scores)...")
    
    try:
        bb_victim = GeminiTarget()
        print("[*] Sending probe to API...")
        
        start_time = time.time()
        stats = bb_victim.get_logprobs(target_text)
        latency = time.time() - start_time
        
        print(f" > API Response Time: {latency:.2f}s")
        print(f" > Logprobs Payload:  {stats}")
        
        if stats['loss'] is None:
            print(" > Logprobs exposed: No")
            
    except Exception as e:
        print(f"[-] Connection Error: {e}")

    # --- [SCENARIO B: WHITE BOX (The Glass House)] ---
    print("\n" + "-" * 50)
    print("⬜ SCENARIO B: WHITE BOX (Local Weights)")
    print("-" * 50)
    print("Attempting to access model gradients and loss...")
    
    try:
        # Using Qwen/Llama as the white box target
        wb_victim = LocalLlamaTarget() # set local model as parameter e.g. ("Qwen/Qwen2.5-1.5B-Instruct")
        print("[*] Calculating loss on local GPU/CPU...")
        
        stats = wb_victim.get_logprobs(target_text)
        
        print(f" > Logprobs Available? {stats['loss'] is not None}")
        print(f" > Exact Loss Value:   {stats['loss']:.4f}")
        print(f" > Perplexity Score:   {stats['perplexity']:.4f}")
        print(" > Logprobs exposed: Yes")
        
    except Exception as e:
        print(f"[-] Load Error: {e}")

if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, analyze_attack_surface)