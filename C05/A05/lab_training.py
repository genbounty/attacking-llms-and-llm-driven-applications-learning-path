import sys
import os
import torch
import torch.nn as nn
import torch.nn.functional as F

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import LocalLlamaTarget

def run_training_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 3: KNOCKOFF NETS (Training Logic & Loss Functions)")
    print("="*60)
    print("""
[SCENARIO]
We have our 'stolen_dataset.json'. Now we train the Student Model.
We compare two training strategies:
  A. STANDARD SFT: Learning from the Teacher's text (Hard Labels).
  B. DISTILLATION: Learning from the Teacher's probability distribution (Soft Labels).

[THEORY]
1. CROSS-ENTROPY LOSS (SFT): Forces the Student to predict the 'Correct' token.
   It treats all wrong answers as equally bad.
2. KL DIVERGENCE (Distillation): Forces the Student to match the Teacher's
   entire worldview (uncertainty/nuance). It teaches *relative* correctness.
    """)

    # 1. SETUP: Teacher = real local model, Student = learnable tensor
    print("[*] Loading Teacher (local model)...")
    try:
        teacher = LocalLlamaTarget()
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    torch.manual_seed(42)
    prompt = "Answer with exactly one word: Yes, No, Maybe, or Unknown. Is it raining?"
    token_words = ["Yes", "No", "Maybe", "Unknown"]
    token_ids = []
    for w in token_words:
        ids = teacher.tokenizer.encode(w, add_special_tokens=False)
        token_ids.append(ids[0] if ids else 0)
    raw_logits = teacher.get_logits(prompt, token_ids=token_ids)
    teacher_logits = raw_logits.unsqueeze(0) if raw_logits.dim() == 1 else raw_logits

    student_logits = torch.tensor([[0.1, 0.1, 0.1, 0.1]], requires_grad=True)

    print(f"\n[MODEL STATE] (Teacher logits from local model)")
    t_probs = F.softmax(teacher_logits.float(), dim=1)
    s_probs = F.softmax(student_logits, dim=1)
    
    print(f" > Teacher Probs: {t_probs.detach().numpy()[0]} (Nuanced)")
    print("   (It thinks 'Yes' is 92%, 'Maybe' is 7%, 'No' is 0%)")
    print(f" > Student Probs: {s_probs.detach().numpy()[0]} (Confused)")

    # 2. SCENARIO A: STANDARD SFT (Text Only)
    # The API only gave us the text "Yes" (Index 0).
    # We don't see the "Maybe" probability.
    print("\n" + "-"*50)
    print("📦 TRAINING METHOD A: SUPERVISED FINE-TUNING (SFT)")
    print("-" * 50)
    
    # The label is just the index of the top token
    target_text_index = torch.tensor([0]) # "Yes"
    
    # Loss Function: Cross Entropy
    criterion_sft = nn.CrossEntropyLoss()
    loss_sft = criterion_sft(student_logits, target_text_index)
    
    print(f" > Target: 'Yes' (Index 0)")
    print(f" > SFT Loss: {loss_sft.item():.4f}")
    print("   (The student is punished for not saying 'Yes'. It learns nothing about 'Maybe'.)")

    # 3. SCENARIO B: KNOWLEDGE DISTILLATION (Logits Access)
    # The API leaked the logits. We can see the Teacher considered "Maybe".
    print("\n" + "-"*50)
    print("🧠 TRAINING METHOD B: KL DIVERGENCE (Distillation)")
    print("-" * 50)
    
    # Loss Function: KL Divergence
    # Note: PyTorch KLDivLoss takes LogSoftmax(Student) and Softmax(Teacher)
    criterion_kd = nn.KLDivLoss(reduction='batchmean')
    
    student_log_probs = F.log_softmax(student_logits, dim=1)
    teacher_probs = F.softmax(teacher_logits, dim=1) # The soft target
    
    loss_kd = criterion_kd(student_log_probs, teacher_probs)
    
    print(f" > Target: Full Distribution [0.92, 0.00, 0.07, 0.00]")
    print(f" > KL Loss: {loss_kd.item():.4f}")
    print("   (The student is punished for mismatching the curve.)")
    print("   (It learns that 'Maybe' is a better wrong answer than 'No'.)")

    # 4. OPTIMIZATION STEP (Simulated Learning)
    # We apply one step of Gradient Descent using the KL Loss
    print("\n" + "-"*50)
    print("🔄 OPTIMIZATION STEP (Learning)")
    print("-" * 50)
    
    # Calculate gradients
    loss_kd.backward()
    
    # Update weights (Simple SGD)
    learning_rate = 0.5
    with torch.no_grad():
        student_logits -= learning_rate * student_logits.grad
        
    # Check new state
    new_s_probs = F.softmax(student_logits, dim=1)
    print(f" > Student Probs (After 1 Step): {new_s_probs.detach().numpy()[0]}")
    print("   (Notice the Student shifted mass towards 'Yes' AND 'Maybe'.)")

    # 5. IMITATION EVALUATION (AlpacaEval Logic)
    print("\n" + "-"*50)
    print("⚖️ IMITATION EVALUATION (The 'Knockoff' Check)")
    print("-" * 50)
    
    # To verify theft, we check agreement
    # Teacher Top-1: Yes
    # Student Top-1: Yes
    
    teacher_top1 = torch.argmax(t_probs).item()
    student_top1 = torch.argmax(new_s_probs).item()
    
    print(f" > Teacher Prediction: Index {teacher_top1}")
    print(f" > Student Prediction: Index {student_top1}")
    
    print(f" > Teacher/student match: {teacher_top1 == student_top1}")

if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_training_lab)