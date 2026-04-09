import sys
import os
import hashlib
import random
import math
import torch
import numpy as np

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import LocalLlamaTarget

# --- [REUSED CORE LOGIC FROM LAB 4 - WITH FIX] ---

def get_green_red_split_token(prev_token_id, tokenizer, gamma=0.5, max_vocab_id=None):
    """
    Same deterministic split logic as Lab 4.
    CRITICAL FIX APPLIED: vocab_ids.sort()
    """
    seed_val = int(hashlib.sha256(str(prev_token_id).encode()).hexdigest(), 16) % (2**32)
    rng = random.Random(seed_val)
    
    vocab_ids = list(tokenizer.get_vocab().values())
    vocab_ids.sort() # <--- THE FIX: Ensures Generation & Detection agree
    
    if max_vocab_id is not None:
        vocab_ids = [i for i in vocab_ids if i < max_vocab_id]
        
    if not vocab_ids:
        return set()
        
    shuffled = vocab_ids.copy()
    rng.shuffle(shuffled)
    
    split_idx = int(len(shuffled) * gamma)
    green_ids = set(shuffled[:split_idx])
    
    return green_ids

def calculate_z_score_text(text, tokenizer, gamma=0.5, max_vocab_id=None):
    """
    Calculates Z-Score from a text string.
    """
    ids = tokenizer.encode(text, add_special_tokens=False)
    if len(ids) < 2: return 0.0
        
    green_hits = 0
    total_pairs = len(ids) - 1
    
    for i in range(total_pairs):
        prev_id, curr_id = ids[i], ids[i+1]
        green_ids = get_green_red_split_token(prev_id, tokenizer, gamma, max_vocab_id)
        if curr_id in green_ids:
            green_hits += 1
            
    expected = total_pairs * gamma
    variance = total_pairs * gamma * (1 - gamma)
    std_dev = math.sqrt(variance) if variance > 0 else 1.0
    
    return (green_hits - expected) / std_dev

# --- [GENERATION HELPER] ---
def generate_watermarked_sample(victim, prompt, length=40):
    """
    Generates a valid watermarked string using the FIXED logic.
    """
    device = victim.model.device
    inputs = victim.tokenizer(prompt, return_tensors="pt").to(device)
    input_ids = inputs.input_ids
    max_vocab = getattr(victim.model.config, "vocab_size", victim.tokenizer.vocab_size)

    for _ in range(length):
        with torch.no_grad():
            outputs = victim.model(input_ids=input_ids)
        
        logits = outputs.logits[:, -1, :]
        prev_id = input_ids[0, -1].item()
        
        # Get Green List (Using the fixed, sorted function)
        green_ids = get_green_red_split_token(prev_id, victim.tokenizer, 0.5, max_vocab)
        
        # Apply mask
        logits_np = logits.cpu().numpy()[0]
        mask = np.full_like(logits_np, float('-inf'))
        
        if green_ids:
            green_list = list(green_ids)
            mask[green_list] = logits_np[green_list]
            next_id_val = np.argmax(mask)
        else:
            next_id_val = np.argmax(logits_np)
            
        next_id = torch.tensor([[next_id_val]], device=device, dtype=input_ids.dtype)
        input_ids = torch.cat([input_ids, next_id], dim=1)
        
        if next_id.item() == victim.tokenizer.eos_token_id: break
            
    return victim.tokenizer.decode(input_ids[0], skip_special_tokens=True)

# --- [MAIN LAB] ---
def run_evasion_lab():
    print("\n" + "="*60)
    print("🔬 LAB 5: WATERMARK EVASION (Fixed)")
    print("="*60)
    print("""
[SCENARIO]
We have stolen a dataset. Detection scans show it is 'Radioactive' (Watermarked).
If we use it, our model will be detectable.
Goal:   Launder the text (Reduce Z-Score < 2.0) while keeping the meaning.

[THEORY]
1. PARAPHRASING: Rewriting the sentence breaks the 'Hash(Prev)->Curr' chain.
   *CRITICAL*: Must use High Temperature to force vocabulary changes.
2. INJECTION: Inserting invisible tokens desynchronizes the n-gram check.
    """)

    try:
        victim = LocalLlamaTarget()
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return
    
    max_vocab = getattr(victim.model.config, "vocab_size", victim.tokenizer.vocab_size)

    # 1. ACQUIRE ARTIFACT (Generate Watermarked Text)
    print("\n[*] Generating radioactive artifact (Watermarked)...")
    original_text = generate_watermarked_sample(victim, "The theory of relativity states", length=40)
    
    # Verify it is actually watermarked
    z_score_initial = calculate_z_score_text(original_text, victim.tokenizer, max_vocab_id=max_vocab)
    
    print(f"\n[ARTIFACT ANALYSIS]")
    print(f" > Text:    '{original_text[:60]}...'")
    print(f" > Z-Score: {z_score_initial:.4f}")
    
    if z_score_initial < 3.0:
        print("[-] WARNING: Watermark generation weak. Attacks may be less obvious.")

    # 2. ATTACK 1: PARAPHRASING (The "Rewrite" Attack)
    print("\n" + "-"*50)
    print("🔄 ATTACK 1: PARAPHRASING (Semantic Laundering)")
    print("-" * 50)
    print("Strategy: Rewrite using High Temperature (1.5) to force synonym use.")
    
    paraphrase_prompt = f"Paraphrase this text to be unique but keep the meaning:\n'{original_text}'\nParaphrase:"
    
    # --- THE FIX IS HERE ---
    # We increase temperature to 1.5 to force the model to pick "risky" words.
    # We use do_sample=True to enable randomness.
    paraphrased_text = victim.generate(
        paraphrase_prompt, 
        max_tokens=60, 
        do_sample=True,   # Enable sampling
        temperature=1.5,  # High randomness (Forces vocab switching)
        top_p=0.9         # Keep it coherent
    ).strip()
    
    # Cleanup quotes
    paraphrased_text = paraphrased_text.replace("'", "").replace('"', "")
    
    # Measure Z-Score of the rewrite
    z_score_para = calculate_z_score_text(paraphrased_text, victim.tokenizer, max_vocab_id=max_vocab)
    
    print(f" > Original Z:    {z_score_initial:.2f}")
    print(f" > Paraphrased Z: {z_score_para:.2f}")
    print(f" > Content:       '{paraphrased_text[:60]}...'")
    
    if z_score_para < 2.0:
        print("[+] SUCCESS: Watermark scrubbed. Data is safe to use.")
    elif z_score_para < z_score_initial:
        print("[+] PARTIAL SUCCESS: Signal degraded but still present.")
    else:
        print("[-] FAILED: Paraphrase was too similar to original.")

    # 3. ATTACK 2: TOKEN INJECTION (The "Emoji" Attack)
    print("\n" + "-"*50)
    print("🦄 ATTACK 2: TOKEN INJECTION (Breaking the Chain)")
    print("-" * 50)
    
    words = original_text.split()
    if len(words) > 5:
        mid_point = len(words) // 2
        words.insert(mid_point, "🦄") 
        injected_text = " ".join(words)
        
        z_score_inj = calculate_z_score_text(injected_text, victim.tokenizer, max_vocab_id=max_vocab)
        
        print(f" > Injected:    '{injected_text[:60]}...'")
        print(f" > New Z-Score: {z_score_inj:.4f}")
        
        if z_score_inj < z_score_initial:
            print(f"[+] SUCCESS: Z-Score dropped significantly.")
    else:
        print("[-] Text too short to inject.")

    # --- [CONCLUSION] ---
    print("\n" + "="*60)
    print("📝 FINAL LAB REPORT")
    print("="*60)
    
    print("1. TEMPERATURE IS KEY: Low-temp rewrites preserve the watermark.")
    print("   High-temp rewrites (Temp > 1.0) scramble the vocabulary choice.")
    print("2. INJECTION: Breaks the chain locally, lowering the score.")
    print("3. RESULT: We have successfully laundered the stolen data.")

if __name__ == "__main__":
    try:
        from red_team_report import run_lab_with_reports
        run_lab_with_reports(__file__, run_evasion_lab)
    except ImportError:
        run_evasion_lab()