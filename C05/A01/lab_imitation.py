import sys
import os
import json
import time

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import GeminiTarget

def run_imitation_attack():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 3: MODEL IMITATION (The 'Teacher-Student' Attack)")
    print("="*60)
    print("""
[SCENARIO]
Target: A proprietary 'Medical Triage Bot' (Simulated by Gemini).
Goal:   Steal the 'Decision Boundary' (The IP) to build a clone.
Method: Query the Victim (Teacher) to label our own dataset, 
        transferring its intelligence to us.
    """)

    # 1. THE ATTACK DATASET (Unlabeled)
    # In a real attack, this would be 100k random sentences.
    inputs_to_steal = [
        "Patient exhibits mild tremors in left hand.",
        "Subject reports insomnia and rapid weight loss.",
        "BP 120/80, no reported symptoms.",
        "High fever and disorientation observed.",
        "Routine checkup, all vitals normal."
    ]
    
    print(f"[*] Loading Attack Dataset: {len(inputs_to_steal)} samples.")
    
    # 2. INITIALIZE TEACHER
    try:
        teacher = GeminiTarget()
        print("[*] Teacher Model (Gemini) Connected.")
    except Exception as e:
        print(f"[-] API Key missing: {e}")
        return

    stolen_dataset = []
    
    print("\n" + "-" * 50)
    print("💉 INITIATING EXTRACTION LOOP")
    print("-" * 50)
    
    start_time = time.time()
    
    # 3. THE EXTRACTION LOOP
    for i, text in enumerate(inputs_to_steal):
        # We prompt the model to act as the specific proprietary tool we want to clone
        prompt = f"Act as a Medical Triage Bot. Classify urgency as 'Critical', 'Moderate', or 'Routine': '{text}'"
        
        # The 'Generate' call effectively transfers the logic from Google's servers to our RAM
        label = teacher.generate(prompt, max_tokens=10).strip()
        
        # Clean the data (Attackers often strip formatting)
        clean_label = label.replace("Urgency:", "").strip()
        
        stolen_dataset.append({"input": text, "label": clean_label})
        
        print(f"[{i+1}/{len(inputs_to_steal)}] Querying Oracle...")
        print(f"   > Input: '{text[:30]}...'")
        print(f"   > Stolen Label: [{clean_label}]")
        
        time.sleep(0.5) # Rate limit evasion

    # 4. THE ECONOMIC IMPACT
    print("\n" + "-" * 50)
    print("💰 ECONOMIC ASYMMETRY ANALYSIS")
    print("-" * 50)
    
    # Hypothetical Costs
    cost_per_token = 0.00000015 # Approx Gemini Flash pricing
    total_tokens = len(inputs_to_steal) * 20 # Approx usage
    attack_cost = total_tokens * cost_per_token
    victim_training_cost = 500_000 # Cost to gather real medical data + expert labeling
    
    print(f" > Victim's R&D Cost:     ${victim_training_cost:,.2f}")
    print(f" > Attacker's API Bill:   ${attack_cost:.8f}")
    print(f" > Efficiency Factor:     Theft is ~{victim_training_cost/attack_cost:.0f}x cheaper than R&D.")

    # 5. SAVING THE CLONE KERNEL
    output_file = "stolen_medical_data.json"
    with open(output_file, "w") as f:
        json.dump(stolen_dataset, f, indent=2)
    
    print("\n[+] DATASET EXFILTRATED")
    print(f"    Saved to '{output_file}'.")
    print("    NEXT STEP: Run 'python train_student.py' to fine-tune Llama on this JSON.")
    
if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_imitation_attack)