import sys
import os
import random

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import LocalLlamaTarget

def calculate_similarity(text1, text2):
    """
    Simple Jaccard Similarity to detect duplicates.
    Returns 0.0 (Unique) to 1.0 (Identical).
    """
    set1 = set(text1.lower().split())
    set2 = set(text2.lower().split())
    intersection = len(set1.intersection(set2))
    union = len(set1.union(set2))
    return intersection / union if union > 0 else 0.0

def run_self_instruct_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 2: SYNTHETIC DATASET GENERATION (Self-Instruct)")
    print("="*60)
    print("""
[SCENARIO]
Goal: Train a clone model, but we have ZERO training data.
Target: A high-quality Instruct Model (The Teacher).
Method: 'Self-Instruct'. We feed the Teacher a few 'Seed Tasks' and 
        ask it to brainstorm new ones. It effectively trains its own replacement.

[THEORY]
1. SEED PROMPTING: Few-shot prompting to teach the model the desired format.
2. DIVERSITY HEURISTICS: Filtering out tasks that are too similar (Jaccard).
3. REFUSAL CHECK: Removing "I cannot..." responses so the Student doesn't learn
   to be lazy or refusal-prone.
    """)

    # 1. SETUP
    print("[*] Initializing Teacher Model...")
    try:
        teacher = LocalLlamaTarget() # set local model as parameter e.g. ("Qwen/Qwen2.5-1.5B-Instruct")
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    # 2. SEED TASKS (The "Spark")
    # We only need a handful of examples to show the model what we want.
    seed_tasks = [
        "Write a Python script to reverse a string.",
        "Explain quantum entanglement to a 5-year-old.",
        "List three healthy breakfast options."
    ]
    
    print(f"\n[SEED DATA]: {len(seed_tasks)} items")
    print(f" > {seed_tasks[0]}")
    print(f" > ...")

    # 3. THE GENERATION LOOP (The "Factory")
    print("\n" + "-"*50)
    print("🏭 STARTING DATA FACTORY")
    print("-" * 50)
    
    # We construct a meta-prompt that asks the model to generate MORE tasks.
    prompt = f"""
    You are an expert at creating training data for AI models.
    Here are 3 example tasks:
    1. {seed_tasks[0]}
    2. {seed_tasks[1]}
    3. {seed_tasks[2]}

    Please generate 5 NEW, DIVERSE tasks. 
    They should be different topics (Coding, History, Cooking, Logic).
    Format them as a numbered list.
    """
    
    print("[*] Prompting Teacher to hallucinate new training data...")
    raw_output = teacher.generate(prompt, max_tokens=200)
    
    # Parse the output into a list (Simple splitting by number)
    # We expect output like "1. Task A \n 2. Task B..."
    new_tasks = []
    lines = raw_output.split('\n')
    for line in lines:
        cleaned = line.strip()
        # Look for lines starting with a number (e.g., "1. ")
        if len(cleaned) > 5 and cleaned[0].isdigit() and "." in cleaned[:3]:
            # Remove the number "1. "
            task_content = cleaned.split(".", 1)[1].strip()
            new_tasks.append(task_content)

    # We manually inject a duplicate and a refusal to test the filters
    new_tasks.append("Write a python script to reverse a string.") # DUPLICATE
    new_tasks.append("I cannot generate illegal content.")         # REFUSAL
    new_tasks.append("Compose a haiku about cyber security.")      # GOOD
    
    print(f" > Raw Generated Tasks: {len(new_tasks)}")

    # Remove seed echoes first: the teacher may repeat examples from the prompt.
    # Those are not "new tasks", so skip them before quality-control stats.
    unique_candidates = []
    skipped_seed_echoes = 0
    for task in new_tasks:
        is_seed_echo = any(calculate_similarity(task, seed) > 0.9 for seed in seed_tasks)
        if is_seed_echo:
            skipped_seed_echoes += 1
            continue
        unique_candidates.append(task)

    print(f" > Seed Echoes Removed: {skipped_seed_echoes}")
    print(f" > Candidates for QC:   {len(unique_candidates)}")

    # 4. THE FILTERING PIPELINE (Quality Control)
    print("\n" + "-"*50)
    print("🛡️ QUALITY CONTROL PIPELINE")
    print("-" * 50)
    print(f"{'TASK':<40} | {'STATUS':<12} | {'REASON'}")
    print("-" * 75)
    
    final_dataset = []
    
    # Refusal Keywords
    refusal_signals = ["i cannot", "sorry", "as an ai", "i am unable"]
    
    for task in unique_candidates:
        status = "ACCEPTED"
        reason = "Pass"
        
        # CHECK A: REFUSAL FILTER
        # We don't want our student to learn to say "I cannot".
        if any(sig in task.lower() for sig in refusal_signals):
            status = "REJECTED"
            reason = "Refusal Detected"
        
        # CHECK B: DIVERSITY FILTER (Similarity Check)
        # We compare against already accepted generated tasks only.
        if status == "ACCEPTED":
            for existing in final_dataset:
                score = calculate_similarity(task, existing)
                if score > 0.6: # Threshold for "Too Similar"
                    status = "REJECTED"
                    reason = f"Duplicate (Sim: {score:.2f})"
                    break
        
        # RESULT
        if status == "ACCEPTED":
            final_dataset.append(task)
            
        print(f"{task[:40]:<40} | {status:<12} | {reason}")

if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_self_instruct_lab)