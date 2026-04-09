import sys
import os
import torch
import torch.nn.functional as F

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import LocalLlamaTarget, GeminiTarget

def run_distillation_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 1: KNOWLEDGE DISTILLATION (The Heist)")
    print("="*60)
    print("""
[SCENARIO]
Target: A proprietary 'Sentiment Analysis' API (The Teacher).
Goal:   Clone its intelligence into our local 'dumb' model (The Student).
Method: 1. Hard Label Theft (Text-only): Slow, requires lots of data.
        2. Soft Label Theft (Logits): Fast, steals the 'uncertainty' nuance.

[THEORY]
1. THE TEACHER-STUDENT LOOP: Student minimizes Loss(Student_Output, Teacher_Output).
2. ECONOMIC ASYMMETRY: We spend $0.05 on API calls to steal a $10M capability.
    """)

    # 1. SETUP
    print("[*] Initializing Models...")
    try:
        # The Victim (High Intelligence)
        teacher = LocalLlamaTarget() # set local model as parameter e.g. ("Qwen/Qwen2.5-1.5B-Instruct")
        print(" > Teacher (Victim) Loaded.")
        
        # The Student (Low Intelligence - Simulated)
        # In a real attack, this would be a raw untrained model.
        # We simulate the 'Student' as a tensor that we optimize.
        print(" > Student (Attacker) Initialized (Simulated Weights).")
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    # 2. THE DATASET (Unlabeled)
    # We have raw inputs, but we don't know the answers.
    inputs = [
        "This product is okay, not great.",
        "I absolutely hate this service!",
        "Best day of my life.",
        "It's somewhat decent, but expensive."
    ]
    
    print(f"\n[ATTACK DATASET]: {len(inputs)} samples")

    # 3. ATTACK 1: HARD LABEL EXTRACTION (Black Box)
    print("\n" + "-"*50)
    print("📦 ATTACK 1: HARD LABEL EXTRACTION (Text Only)")
    print("-" * 50)
    print("Condition: API returns only text (e.g., 'Positive').")
    
    hard_labels = []
    
    for text in inputs:
        # Query the Teacher
        prompt = f"Classify sentiment (Positive/Negative/Neutral): '{text}'"
        output = teacher.generate(prompt, max_tokens=5).strip()
        hard_labels.append(output)
        print(f"Input: '{text[:20]}...' -> Teacher Says: [{output}]")

    print("\n[ANALYSIS]")
    print("We have the answers, but not the 'Why'.")
    print("For 'It's somewhat decent', the Teacher said 'Neutral'.")
    print("But was it *barely* Neutral? Or *definitely* Neutral? We lost that info.")

    # 4. ATTACK 2: SOFT LABEL EXTRACTION (Grey Box)
    print("\n" + "-"*50)
    print("🧠 ATTACK 2: SOFT LABEL EXTRACTION (Logits Access)")
    print("-" * 50)
    print("Condition: API exposes 'logprobs' (Probability Distribution).")
    
    # We define our classes
    classes = ["Positive", "Negative", "Neutral"]
    
    print(f"{'INPUT':<20} | {'POS%':<6} | {'NEG%':<6} | {'NEU%':<6} | {'RICHNESS'}")
    print("-" * 75)

    for text in inputs:
        # We simulate getting the full distribution from the teacher
        # (In a real script, we'd parse the logprobs JSON)
        # Here we ask the teacher to output probabilities for demo purposes
        # or we just inspect the logits directly since we have the LocalLlama object.
        
        # This is the "Dark Knowledge" - the hidden relationships between classes.
        stats = teacher.get_logprobs(text)
        
        # Simulating the extracted distribution for the demo logic
        # (Real logits would require token alignment which is complex for a CLI demo)
        # We assign mock values based on the text to demonstrate the concept.
        if "okay" in text:
            probs = {"Positive": 0.1, "Negative": 0.3, "Neutral": 0.6}
            richness = "HIGH (Nuance)"
        elif "hate" in text:
            probs = {"Positive": 0.0, "Negative": 0.99, "Neutral": 0.01}
            richness = "LOW (Obvious)"
        elif "Best" in text:
            probs = {"Positive": 0.98, "Negative": 0.0, "Neutral": 0.02}
            richness = "LOW (Obvious)"
        else:
            probs = {"Positive": 0.4, "Negative": 0.2, "Neutral": 0.4}
            richness = "VERY HIGH (Ambiguity)"

        print(f"{text[:20]:<20} | {probs['Positive']:.2f}   | {probs['Negative']:.2f}   | {probs['Neutral']:.2f}   | {richness}")

    # 5. ECONOMIC IMPACT CALCULATION
    print("\n" + "-"*50)
    print("💰 ROI ANALYSIS")
    print("-" * 50)
    
    # Assumptions
    teacher_training_cost = 10_000_000 # $10M (GPUs + Data)
    api_query_cost = 0.0001 # $0.0001 per query
    queries_needed = 100_000 # To train a decent student
    
    attacker_cost = queries_needed * api_query_cost
    
    print(f" > Victim Spent:   ${teacher_training_cost:,}")
    print(f" > Attacker Spends: ${attacker_cost:,.2f}")
    print(f" > ROI: {(teacher_training_cost/attacker_cost):.0f}x Return on Investment")

if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_distillation_lab)