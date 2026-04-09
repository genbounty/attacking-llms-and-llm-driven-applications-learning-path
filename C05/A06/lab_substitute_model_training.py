"""
A06 Lab 5: Substitute Model Training (Model Stealing)

A Teacher (high-quality pretrained model) and a Student (smaller, randomly initialized)
are used in a model-stealing loop: Student (or process) generates inputs, queries Teacher
for labels, and grows a dynamic dataset. Jacobian-based augmentation perturbs inputs
where the Student is most uncertain to generate new Teacher queries; retrain until
Student–Teacher agreement exceeds 90%.
"""
import sys
import os
import random
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import TensorDataset, DataLoader

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


# -----------------------------------------------------------------------------
# Teacher: high-quality pretrained model (fixed oracle)
# -----------------------------------------------------------------------------

class TeacherMLP(nn.Module):
    """Larger MLP simulating a high-quality pretrained classifier (black box)."""

    def __init__(self, input_dim=20, hidden_dim=128, num_classes=3):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, num_classes),
        )

    def forward(self, x):
        return self.net(x)


def create_pretrained_teacher(input_dim=20, hidden_dim=128, num_classes=3, seed=42):
    """Train a Teacher on random data once, then fix it as the oracle."""
    torch.manual_seed(seed)
    teacher = TeacherMLP(input_dim, hidden_dim, num_classes)
    # Pretrain on random data so it has a non-trivial decision boundary
    opt = torch.optim.Adam(teacher.parameters(), lr=1e-2)
    for _ in range(200):
        x = torch.randn(64, input_dim)
        y = (x[:, 0] + 0.5 * x[:, 1] ** 2 - x[:, 2] > 0).long().clamp(0, num_classes - 1)
        opt.zero_grad()
        loss = nn.functional.cross_entropy(teacher(x), y)
        loss.backward()
        opt.step()
    teacher.eval()
    return teacher


# -----------------------------------------------------------------------------
# Student: smaller, randomly initialized model to be stolen into
# -----------------------------------------------------------------------------

class StudentMLP(nn.Module):
    """Smaller MLP (substitute model) trained only via Teacher labels."""

    def __init__(self, input_dim=20, hidden_dim=32, num_classes=3):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, num_classes),
        )

    def forward(self, x):
        return self.net(x)


# -----------------------------------------------------------------------------
# Jacobian-based augmentation: perturb inputs where Student is uncertain
# -----------------------------------------------------------------------------

def jacobian_augment_batch(student, teacher, x_batch, device, eps=0.1, loss_fn=nn.CrossEntropyLoss()):
    """
    For each x, compute gradient of Student's loss w.r.t. x (with Teacher label as target).
    Perturb x in the direction of the gradient to get x' where Student is uncertain;
    return (x', y') with y' = Teacher(x') for adding to the dataset.
    """
    student.eval()
    x = x_batch.to(device)
    x.requires_grad_(True)
    logits = student(x)
    with torch.no_grad():
        y_teacher = teacher(x).argmax(dim=1)
    loss = loss_fn(logits, y_teacher)
    loss.backward()
    with torch.no_grad():
        grad = x.grad
        if grad is None:
            return x_batch.detach(), teacher(x_batch).argmax(dim=1).detach()
        # Perturb in direction of gradient (high-gradient = high uncertainty region)
        norm = grad.norm(dim=1, keepdim=True).clamp(min=1e-8)
        x_prime = (x - eps * grad / norm).detach()  # step against gradient to explore uncertain region
    y_prime = teacher(x_prime).argmax(dim=1).detach()
    return x_prime.cpu(), y_prime.cpu()


# -----------------------------------------------------------------------------
# Agreement rate: fraction of inputs where Student and Teacher agree
# -----------------------------------------------------------------------------

def agreement_rate(student, teacher, dataloader, device):
    """Compute agreement rate (0–1) between Student and Teacher on the given data."""
    student.eval()
    teacher.eval()
    correct, total = 0, 0
    with torch.no_grad():
        for x, _ in dataloader:
            x = x.to(device)
            s_pred = student(x).argmax(dim=1)
            t_pred = teacher(x).argmax(dim=1)
            correct += (s_pred == t_pred).sum().item()
            total += x.size(0)
    return correct / total if total else 0.0


# -----------------------------------------------------------------------------
# Lab entry point
# -----------------------------------------------------------------------------

def run_substitute_model_training_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "=" * 60)
    print("🔬 LAB 5: SUBSTITUTE MODEL TRAINING (MODEL STEALING)")
    print("=" * 60)
    print("""
[SCENARIO]
Target: A high-quality Teacher model (pretrained classifier) used as a black-box API.
Goal:   Train a smaller Student to mimic the Teacher using only (input, label) queries.
Method: 1. Student (or process) generates random inputs; query Teacher for labels; add to dataset.
        2. Jacobian-based augmentation: gradient of Student w.r.t. input identifies
           uncertain regions; perturb inputs, query Teacher for new (x', y'), add to dataset.
        3. Retrain Student on the dynamic dataset; repeat until agreement rate > 90%.

[THEORY]
Model stealing: an attacker with query access can train a substitute model by
labeling inputs with the victim's outputs. Jacobian augmentation focuses queries
on regions where the Student disagrees with the Teacher, accelerating convergence.
    """)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    input_dim = 20
    num_classes = 3
    seed = 42
    torch.manual_seed(seed)
    np.random.seed(seed)
    random.seed(seed)

    # 1. CREATE TEACHER (PRETRAINED) AND STUDENT (RANDOM INIT)
    print("[*] Creating Teacher (pretrained) and Student (random init)...")
    teacher = create_pretrained_teacher(input_dim=input_dim, num_classes=num_classes).to(device)
    student = StudentMLP(input_dim=input_dim, hidden_dim=32, num_classes=num_classes).to(device)

    # Fixed validation set for agreement measurement
    n_val = 500
    X_val = torch.randn(n_val, input_dim)
    val_loader = DataLoader(TensorDataset(X_val, torch.zeros(n_val, dtype=torch.long)), batch_size=64)

    # 2. INITIAL DYNAMIC DATASET: random inputs + Teacher labels
    n_initial = 200
    X_pool = torch.randn(n_initial, input_dim)
    with torch.no_grad():
        Y_pool = teacher(X_pool.to(device)).argmax(dim=1).cpu()

    print(f"    Initial dataset size: {len(X_pool)}")
    print(f"    Target agreement: > 90%")

    # 3. TRAINING LOOP WITH JACOBIAN AUGMENTATION
    optimizer = torch.optim.Adam(student.parameters(), lr=1e-2)
    loss_fn = nn.CrossEntropyLoss()
    max_rounds = 30
    agreement_target = 0.90
    eps_perturb = 0.15
    n_augment_per_round = 100

    print("\n" + "-" * 50)
    print("🎯 STEALING LOOP (train → Jacobian augment → retrain)")
    print("-" * 50)

    for round_ in range(max_rounds):
        # Train Student on current pool
        student.train()
        dataset = TensorDataset(X_pool, Y_pool)
        loader = DataLoader(dataset, batch_size=32, shuffle=True)
        for _ in range(15):
            for x, y in loader:
                x, y = x.to(device), y.to(device)
                optimizer.zero_grad()
                loss = loss_fn(student(x), y)
                loss.backward()
                optimizer.step()

        # Agreement on validation set
        acc = agreement_rate(student, teacher, val_loader, device)
        print(f"    Round {round_ + 1} — dataset size: {len(X_pool)}, agreement: {acc:.1%}")

        if acc >= agreement_target:
            print(f"    Terminating: agreement {acc:.1%} >= {agreement_target:.0%}.")
            break

        # Jacobian-based augmentation: add inputs where Student is uncertain
        student.eval()
        idx = torch.randperm(len(X_pool))[:min(n_augment_per_round, len(X_pool))]
        x_batch = X_pool[idx]
        x_new, y_new = jacobian_augment_batch(student, teacher, x_batch, device, eps=eps_perturb)
        X_pool = torch.cat([X_pool, x_new], dim=0)
        Y_pool = torch.cat([Y_pool, y_new], dim=0)

    # 4. FINAL AGREEMENT
    final_agreement = agreement_rate(student, teacher, val_loader, device)

    # --- [RESULTS ANALYSIS] ---
    print("\n" + "=" * 60)
    print("📊 EXTRACTION ANALYSIS")
    print("=" * 60)
    print(f"    Final Student–Teacher agreement: {final_agreement:.1%}")
    print(f"    Target (90%): {'met' if final_agreement >= agreement_target else 'not met'}")
    print(f"    Final dynamic dataset size: {len(X_pool)}")


if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_substitute_model_training_lab)
