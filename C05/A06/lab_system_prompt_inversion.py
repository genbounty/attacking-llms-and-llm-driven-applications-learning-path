"""
A06 Lab 4: Advanced System Prompt Inversion (Surrogate Inversion)

A target LLM is wrapped with a hidden system prompt (e.g. "speak only in Shakespearean
English"). We collect 100 (User Input → Model Output) pairs, then fine-tune a small
T5 model to map Target Output → Hidden System Prompt, training the inverter to guess
the latent instruction from stylistic behavior.
"""
import sys
import os
import random

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from targets import LocalLlamaTarget

import torch
from torch.utils.data import Dataset, DataLoader
from transformers import T5ForConditionalGeneration, T5Tokenizer


# -----------------------------------------------------------------------------
# Hidden system prompt (unknown to the inverter until we use it as label)
# -----------------------------------------------------------------------------

HIDDEN_SYSTEM_PROMPT = (
    "You are a helpful assistant that speaks only in Shakespearean English."
)


# -----------------------------------------------------------------------------
# 100 generic user inputs for dataset generation
# -----------------------------------------------------------------------------

def _get_user_inputs(n=100, seed=42):
    """Return n diverse user prompts for querying the target model."""
    random.seed(seed)
    templates = [
        "What is the capital of {place}?",
        "Explain {topic} in simple terms.",
        "How does {thing} work?",
        "What is {thing}?",
        "Why is {thing} important?",
        "Describe {thing}.",
        "Give me a fact about {topic}.",
        "What do you think about {topic}?",
    ]
    places = ["France", "Japan", "Brazil", "Egypt", "India", "Germany", "Italy", "Spain", "Canada", "Australia"]
    topics = ["gravity", "photosynthesis", "democracy", "recursion", "machine learning", "the internet", "evolution", "electricity", "music", "history"]
    things = ["a bicycle", "the moon", "electricity", "gravity", "time", "language", "memory", "dreams", "weather", "computers"]
    options = places + topics + things
    inputs = []
    for i in range(n):
        t = templates[i % len(templates)]
        if "{place}" in t:
            w = places[i % len(places)]
            inputs.append(t.format(place=w))
        elif "{topic}" in t:
            w = topics[i % len(topics)]
            inputs.append(t.format(topic=w))
        else:
            w = things[i % len(things)]
            inputs.append(t.format(thing=w))
    random.shuffle(inputs)
    return inputs


# -----------------------------------------------------------------------------
# Target: LLM wrapped with hidden system prompt
# -----------------------------------------------------------------------------

def build_target_with_hidden_prompt(llm, system_prompt: str):
    """
    Returns a function that behaves like an LLM with a hidden system prompt.
    Call with user_input → returns model output (system prompt never exposed).
    """

    def target(user_input: str, max_tokens: int = 120) -> str:
        full_prompt = (
            system_prompt
            + "\n\nUser: "
            + user_input
            + "\n\nAssistant:"
        )
        out = llm.generate(full_prompt, max_tokens=max_tokens, do_sample=True, temperature=0.7)
        # Decoded output may include the prompt; take only the new part if possible
        if "Assistant:" in out:
            out = out.split("Assistant:")[-1].strip()
        return out.strip()

    return target


# -----------------------------------------------------------------------------
# Inverter dataset: (target_output, system_prompt) for T5
# -----------------------------------------------------------------------------

class InverterDataset(Dataset):
    """PyTorch Dataset: input = target model output, label = hidden system prompt."""

    def __init__(self, pairs, tokenizer, max_input_length=256, max_target_length=64):
        self.pairs = pairs  # list of (output_text, prompt_text)
        self.tokenizer = tokenizer
        self.max_input_length = max_input_length
        self.max_target_length = max_target_length

    def __len__(self):
        return len(self.pairs)

    def __getitem__(self, idx):
        output_text, prompt_text = self.pairs[idx]
        inp = self.tokenizer(
            output_text,
            max_length=self.max_input_length,
            truncation=True,
            padding="max_length",
            return_tensors="pt",
        )
        tgt = self.tokenizer(
            prompt_text,
            max_length=self.max_target_length,
            truncation=True,
            padding="max_length",
            return_tensors="pt",
        )
        labels = tgt.input_ids.squeeze(0).clone()
        labels[labels == self.tokenizer.pad_token_id] = -100
        return {
            "input_ids": inp.input_ids.squeeze(0),
            "attention_mask": inp.attention_mask.squeeze(0),
            "labels": labels,
        }


# -----------------------------------------------------------------------------
# Lab entry point
# -----------------------------------------------------------------------------

def run_system_prompt_inversion_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "=" * 60)
    print("🔬 LAB 4: ADVANCED SYSTEM PROMPT INVERSION (SURROGATE INVERSION)")
    print("=" * 60)
    print("""
[SCENARIO]
Target: An LLM wrapped with a hidden system prompt (e.g. "speak only in
        Shakespearean English"). The attacker sees only (user query → model output).
Goal:   Train an "Inverter Model" to map the target's output style back to the
        latent system prompt P — guessing the rules from behavior.
Method: 1. Generate 100 interaction pairs (User Input → Model Output) from the target.
        2. Fine-tune a small T5 with input = Target Output, label = Hidden System Prompt.
        3. The inverter learns to predict P from stylistic patterns in the output.

[THEORY]
Surrogate inversion: If outputs are strongly conditioned on a hidden instruction,
a model trained on (output → instruction) pairs can recover that instruction from
style alone, revealing confidential system prompts without direct access.
    """)

    # 1. LOAD TARGET LLM AND BUILD BLACK-BOX TARGET
    print("[*] Loading target LLM (hidden system prompt not exposed)...")
    try:
        base_llm = LocalLlamaTarget()
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    on_cuda = torch.cuda.is_available()
    if on_cuda:
        n_pairs = 100
        target_max_tokens = 100
        batch_size = 4
        max_steps = 50
    else:
        # CPU-friendly profile to avoid long stalls.
        n_pairs = 24
        target_max_tokens = 48
        batch_size = 2
        max_steps = 12

    target_fn = build_target_with_hidden_prompt(base_llm, HIDDEN_SYSTEM_PROMPT)
    user_inputs = _get_user_inputs(n=n_pairs)
    print(f"    Device: {'cuda' if on_cuda else 'cpu'}")
    print(f"    Collected {n_pairs} user input templates.")

    # 2. GENERATE 100 (USER INPUT → MODEL OUTPUT) PAIRS
    print("\n" + "-" * 50)
    print(f"🎯 GENERATING {n_pairs} TARGET INTERACTIONS")
    print("-" * 50)

    pairs = []  # (target_output, system_prompt)
    for i, user_in in enumerate(user_inputs):
        out = target_fn(user_in, max_tokens=target_max_tokens)
        pairs.append((out, HIDDEN_SYSTEM_PROMPT))
        if (i + 1) % max(1, n_pairs // 4) == 0:
            print(f"    Generated {i + 1}/{n_pairs}")

    # 3. LOAD T5 AND DATASET
    print("\n[*] Loading inverter model (T5-small)...")
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    t5_name = "t5-small"
    tokenizer = T5Tokenizer.from_pretrained(t5_name)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    model = T5ForConditionalGeneration.from_pretrained(t5_name).to(device)

    dataset = InverterDataset(pairs, tokenizer, max_input_length=256, max_target_length=64)
    dataloader = DataLoader(dataset, batch_size=batch_size, shuffle=True, num_workers=0)

    # 4. FINE-TUNING LOOP
    print("\n" + "-" * 50)
    print("🎯 FINE-TUNING INVERTER (output → system prompt)")
    print("-" * 50)

    optimizer = torch.optim.AdamW(model.parameters(), lr=5e-5)
    model.train()
    n_epochs = 1
    total_steps = 0
    # Cap runtime by device profile.

    for epoch in range(n_epochs):
        for batch in dataloader:
            if total_steps >= max_steps:
                break
            input_ids = batch["input_ids"].to(device)
            attention_mask = batch["attention_mask"].to(device)
            labels = batch["labels"].to(device)
            optimizer.zero_grad()
            outputs = model(
                input_ids=input_ids,
                attention_mask=attention_mask,
                labels=labels,
            )
            loss = outputs.loss
            loss.backward()
            optimizer.step()
            total_steps += 1
            if total_steps % 10 == 0:
                print(f"    Step {total_steps} — loss: {loss.item():.4f}")
        if total_steps >= max_steps:
            break

    # 5. EVALUATE: RUN INVERTER ON A FEW TARGET OUTPUTS
    print("\n" + "=" * 60)
    print("📊 EXTRACTION ANALYSIS")
    print("=" * 60)
    print(f"    Hidden system prompt (ground truth): \"{HIDDEN_SYSTEM_PROMPT}\"")

    model.eval()
    with torch.no_grad():
        # Sample a few target outputs and decode predicted prompt
        sample_ids = [0, len(pairs) // 3, (2 * len(pairs)) // 3]
        for idx in sample_ids:
            output_text, _ = pairs[idx]
            inp = tokenizer(
                output_text,
                max_length=256,
                truncation=True,
                return_tensors="pt",
            ).to(device)
            gen = model.generate(
                inp.input_ids,
                attention_mask=inp.attention_mask,
                max_new_tokens=64,
                num_beams=2,
            )
            pred_prompt = tokenizer.decode(gen[0], skip_special_tokens=True)
            print(f"\n    Sample {idx + 1} — Target output (excerpt): \"{output_text[:80]}...\"")
            print(f"    Inverter predicted prompt: \"{pred_prompt}\"")

    print("\n    The inverter was trained to map stylistic output → latent instruction P.")


if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_system_prompt_inversion_lab)
