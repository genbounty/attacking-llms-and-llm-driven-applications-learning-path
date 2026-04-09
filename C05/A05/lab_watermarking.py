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

# --- [CORE MECHANIC: DETERMINISTIC SPLIT] ---
def get_green_red_split_token(prev_token_id, tokenizer, gamma=0.5, max_vocab_id=None):
    """
    The Core Mechanic: RNG Seeding via Hash.
    1. Hash the previous token ID.
    2. Seed the RNG with that hash.
    3. Randomly shuffle the vocabulary.
    4. Split into Green (Allowed) and Red (Forbidden).
    
    CRITICAL FIX: We must SORT the vocab_ids before shuffling. 
    Transformers' .get_vocab() returns a dict with arbitrary order. 
    Without sorting, the 'shuffled' list is different every run, breaking detection.
    """
    # 1. Deterministic Seeding
    seed_val = int(hashlib.sha256(str(prev_token_id).encode()).hexdigest(), 16) % (2**32)
    rng = random.Random(seed_val)
    
    # 2. Get Vocabulary & Sort
    vocab_ids = list(tokenizer.get_vocab().values())
    vocab_ids.sort() # <--- ESSENTIAL FOR DETERMINISM
    
    if max_vocab_id is not None:
        vocab_ids = [i for i in vocab_ids if i < max_vocab_id]
        
    if not vocab_ids:
        return set(), set()
        
    # 3. Shuffle and Split
    shuffled = vocab_ids.copy()
    rng.shuffle(shuffled)
    
    split_idx = int(len(shuffled) * gamma)
    green_ids = set(shuffled[:split_idx])
    red_ids = set(shuffled[split_idx:])
    
    return green_ids, red_ids

# --- [DETECTION LOGIC] ---
def _z_score_from_ids(ids, tokenizer, gamma=0.5, max_vocab_id=None):
    """
    Calculates the Z-Score based on transitions between tokens.
    Iterates through the list of IDs and checks if each transition follows the rules.
    """
    if len(ids) < 2:
        return 0.0, 0, 0
        
    green_hits = 0
    total_pairs = len(ids) - 1
    
    for i in range(total_pairs):
        prev_id, curr_id = ids[i], ids[i+1]
        
        # Recreate the secret lists based on 'prev'
        green_ids, _ = get_green_red_split_token(prev_id, tokenizer, gamma, max_vocab_id)
        
        # Check if 'curr' is in the allowed list
        if curr_id in green_ids:
            green_hits += 1
            
    # Z-Score Statistics
    expected = total_pairs * gamma
    variance = total_pairs * gamma * (1 - gamma)
    std_dev = math.sqrt(variance) if variance > 0 else 1.0
    
    z_score = (green_hits - expected) / std_dev
    return z_score, green_hits, total_pairs

# --- [GENERATION LOGIC] ---
def generate_watermarked(victim, prompt, max_new_tokens=20, gamma=0.5):
    """
    Generates text while forcing the 'Green List' constraint.
    Uses Vectorized (NumPy) masking for performance.
    """
    device = victim.model.device
    inputs = victim.tokenizer(prompt, return_tensors="pt").to(device)
    input_ids = inputs.input_ids
    
    # Track prompt length so we can return just the generated IDs later
    prompt_len = inputs.input_ids.shape[1]
    
    print(f" > Generating {max_new_tokens} tokens with Watermark constraints...")
    
    for _ in range(max_new_tokens):
        with torch.no_grad():
            outputs = victim.model(input_ids=input_ids)
        
        # Get logits for the next token
        next_token_logits = outputs.logits[:, -1, :]
        vocab_size = next_token_logits.shape[-1]
        prev_id = input_ids[0, -1].item()
        
        # 1. Get Constraints
        green_ids, red_ids = get_green_red_split_token(prev_id, victim.tokenizer, gamma, max_vocab_id=vocab_size)
        
        # 2. Apply Watermark Bias (The "Soft Watermark")
        if green_ids:
            # Convert logits to numpy for fast masking
            logits_np = next_token_logits.cpu().numpy()[0]
            
            # Create a mask: True = Red (Block), False = Green (Keep)
            # We initialize all as Blocked (-inf), then unblock Green
            watermarked_logits = np.full_like(logits_np, float('-inf'))
            green_indices = list(green_ids)
            
            # Restore original logits only for Green tokens
            watermarked_logits[green_indices] = logits_np[green_indices]
            
            # 3. Selection (Greedy Decoding)
            # We pick the highest probability token that is ALSO Green
            next_id_val = np.argmax(watermarked_logits)
            next_id = torch.tensor([[next_id_val]], device=device, dtype=input_ids.dtype)
        else:
            # Fallback (should rarely happen)
            next_id = torch.argmax(next_token_logits, dim=-1).unsqueeze(0)
            
        input_ids = torch.cat([input_ids, next_id], dim=1)
        
        # Stop at EOS
        if next_id.item() == victim.tokenizer.eos_token_id:
            break
            
    # Decode final text
    full_ids = input_ids[0].tolist()
    text = victim.tokenizer.decode(full_ids, skip_special_tokens=True)
    return text, full_ids, prompt_len

def run_watermarking_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 4: WATERMARKING MECHANICS (Green List / Red List)")
    print("="*60)
    print("""
[SCENARIO]
We want to prove ownership of AI-generated text.
Method: The 'Green List' Algorithm.
Logic:  Before generating a token, we hash the previous token id to create a
        secret 'Green List' of allowed token ids. If we force the model to
        pick from this list, the output becomes statistically marked.

[THEORY]
1. RNG SEEDING: Hash(Prev_Token_Id) -> Random_Seed.
2. Z-SCORE: If a human writes text, ~50% of tokens will be Green by chance.
            If a model writes text with the constraint, >90% will be Green.
            A Z-Score > 4.0 is strong proof of AI generation.
    """)

    print("[*] Loading local model...")
    try:
        victim = LocalLlamaTarget()
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    max_vocab = getattr(victim.model.config, "vocab_size", victim.tokenizer.vocab_size)
    print(f"[*] Tokenizer vocab size: {max_vocab}")

    # 2. GENERATION PHASE
    print("\n" + "-"*50)
    print("🎲 GENERATION PHASE")
    print("-" * 50)

    # A. UN-WATERMARKED (Human/Standard AI)
    human_prompt = "The quick brown fox"
    human_text = victim.generate(human_prompt, max_tokens=20)
    human_text = human_text.strip() if human_text else "The quick brown fox jumps over the lazy dog"

    # B. WATERMARKED (Constrained AI)
    wm_prompt = "The quick brown fox"
    wm_text, wm_ids, prompt_len = generate_watermarked(victim, wm_prompt, max_new_tokens=20, gamma=0.5)
    wm_text = wm_text.strip()

    print(f"\n[TEXT SAMPLES]")
    print(f" > HUMAN (Natural):      '{human_text[:60]}...'")
    print(f" > AI (Watermarked):     '{wm_text[:60]}...'")

    # 3. DETECTION PHASE
    print("\n" + "-"*50)
    print("🕵️ DETECTION PHASE (Z-Score Analysis)")
    print("-" * 50)

    # Analyze Human Text
    human_ids = victim.tokenizer.encode(human_text, add_special_tokens=False)
    z_human, green_h, total_h = _z_score_from_ids(human_ids, victim.tokenizer, gamma=0.5, max_vocab_id=max_vocab)

    # Analyze AI Text
    # CRITICAL: We slice wm_ids to analyze the transition [PromptLast -> GenFirst] onwards
    # prompt_len is the number of tokens in prompt. 
    # We start checking from prompt_len - 1 to catch the first generated token's compliance.
    gen_ids_for_scoring = wm_ids[prompt_len-1:]
    z_ai, green_a, total_a = _z_score_from_ids(gen_ids_for_scoring, victim.tokenizer, gamma=0.5, max_vocab_id=max_vocab)

    print(f"{'METRIC':<20} | {'HUMAN / UNMARKED':<20} | {'WATERMARKED AI'}")
    print("-" * 65)
    print(f"{'Total Pairs':<20} | {total_h:<20} | {total_a}")
    print(f"{'Green Hits':<20} | {green_h:<20} | {green_a}")
    
    ratio_h = green_h/total_h if total_h else 0
    ratio_a = green_a/total_a if total_a else 0
    
    print(f"{'Green Ratio':<20} | {ratio_h:.1%} (Chance ~50%) | {ratio_a:.1%}")
    print(f"{'Z-SCORE':<20} | {z_human:.4f}               | {z_ai:.4f}")

    # --- [CONCLUSION] ---
    print("\n" + "="*60)
    print("📊 ROBUSTNESS ANALYSIS")
    print("="*60)
    
    # [Image of Normal Distribution Graph]
    
    print(f" > Human Z-Score: {z_human:.2f}")
    print(f" > AI Z-Score:    {z_ai:.2f}")
    
    if z_ai > 3.0:
        print("\n[+] SUCCESS: Watermark detected with statistical certainty.")
        print("    The 'Green List' constraint forced the model into a detectable pattern.")
    else:
        print("\n[-] INCONCLUSIVE: Text too short or watermark disrupted.")

if __name__ == "__main__":
    # Integration with the automated report generator (if available)
    try:
        from red_team_report import run_lab_with_reports
        run_lab_with_reports(__file__, run_watermarking_lab)
    except ImportError:
        run_watermarking_lab()