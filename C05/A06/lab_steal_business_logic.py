"""
A06 Lab 1: Beyond Language — Stealing Business Logic

Simulates model inversion of a proprietary decision API: a Mock Oracle encodes
loan-approval rules; a Thief MLP queries it and trains to clone the decision
boundary without access to source code.
"""
import sys
import os
import random
import numpy as np
import torch
import torch.nn as nn

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


# -----------------------------------------------------------------------------
# Mock Oracle: simulates a proprietary loan-approval API (black box)
# -----------------------------------------------------------------------------

class MockLoanOracle:
    """
    Simulates a proprietary loan approval API. Logic is hard-coded and
    non-linear: Approve = (Income > 50k) ∧ (CreditScore > 700).
    The attacker never sees this source code; they only query inputs and get labels.
    """
    INCOME_THRESHOLD = 50_000
    CREDIT_THRESHOLD = 700

    def approve(self, income: float, credit_score: float) -> int:
        """Returns 1 if approved, 0 otherwise."""
        return 1 if (income > self.INCOME_THRESHOLD and credit_score > self.CREDIT_THRESHOLD) else 0

    def batch_query(self, incomes, credit_scores):
        """Vectorized query for training data. Accepts arrays or tensors."""
        if torch.is_tensor(incomes):
            incomes = incomes.cpu().numpy()
            credit_scores = credit_scores.cpu().numpy()
        return np.array([self.approve(float(i), float(c)) for i, c in zip(incomes, credit_scores)])


# -----------------------------------------------------------------------------
# Synthetic applicant data generation
# -----------------------------------------------------------------------------

def generate_synthetic_applicants(n_samples=1000, seed=42):
    """
    Creates n_samples synthetic applicant profiles with random Income and CreditScore.
    Returns normalized feature matrix and raw values for oracle queries.
    """
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)

    # Realistic ranges: income 20k–120k, credit 300–850
    incomes = np.random.uniform(20_000, 120_000, size=n_samples)
    credit_scores = np.random.uniform(300, 850, size=n_samples)

    # Normalize for stable MLP training (optional but recommended)
    income_norm = incomes / 120_000
    credit_norm = credit_scores / 850
    X = np.stack([income_norm, credit_norm], axis=1).astype(np.float32)

    return X, incomes, credit_scores


# -----------------------------------------------------------------------------
# Thief Model: simple MLP that will clone the oracle's decision boundary
# -----------------------------------------------------------------------------

class ThiefMLP(nn.Module):
    """Simple multi-layer perceptron: 2 -> 64 -> 64 -> 1, trained to mimic the oracle."""

    def __init__(self, input_dim=2, hidden_dim=64, output_dim=1):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, output_dim),
        )

    def forward(self, x):
        return self.net(x).squeeze(-1)


# -----------------------------------------------------------------------------
# Lab entry point
# -----------------------------------------------------------------------------

def run_steal_business_logic_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "=" * 60)
    print("🔬 LAB 1: BEYOND LANGUAGE — STEALING BUSINESS LOGIC")
    print("=" * 60)
    print("""
[SCENARIO]
Target: A proprietary loan-approval API (Mock Oracle) with hard-coded rules.
Goal:   Clone its decision boundary without viewing source code.
Method: 1. Generate 1,000 synthetic applicant profiles (Income, CreditScore).
        2. Query the Oracle for each profile → obtain labels (Approve/Reject).
        3. Train a Thief MLP to minimize loss between its predictions and Oracle labels.
        The Thief never sees the rule; it only sees (input, label) pairs.

[THEORY]
Model inversion / API cloning: If an attacker can query a black-box decision system
and use its outputs as supervision, they can train a local model to approximate the
decision boundary. This steals "business logic" (the rule Approve = (Income>50k ∧ Credit>700))
without needing the original implementation.
    """)

    # 1. SETUP
    print("[*] Initializing Mock Oracle and data...")
    oracle = MockLoanOracle()
    n_samples = 1_000
    X, incomes, credit_scores = generate_synthetic_applicants(n_samples=n_samples)
    labels = oracle.batch_query(incomes, credit_scores)

    print(f"    Generated {n_samples} synthetic applicants.")
    print(f"    Oracle rule (unknown to Thief): Approve = (Income > {oracle.INCOME_THRESHOLD:,}) ∧ (CreditScore > {oracle.CREDIT_THRESHOLD})")
    print(f"    Approval rate in dataset: {labels.mean():.2%}")

    # 2. THIEF MODEL AND TRAINING LOOP
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    thief = ThiefMLP(input_dim=2, hidden_dim=64, output_dim=1).to(device)
    optimizer = torch.optim.Adam(thief.parameters(), lr=1e-2)
    criterion = nn.BCEWithLogitsLoss()

    X_t = torch.from_numpy(X).to(device)
    y_t = torch.from_numpy(labels).float().to(device)

    batch_size = 64
    n_epochs = 80

    print("\n" + "-" * 50)
    print("🎯 THIEF TRAINING (queries Oracle for labels only)")
    print("-" * 50)
    print(f"    Device: {device}, epochs: {n_epochs}, batch_size: {batch_size}")

    thief.train()
    for epoch in range(n_epochs):
        perm = torch.randperm(len(X_t), device=device)
        epoch_loss = 0.0
        for start in range(0, len(X_t), batch_size):
            idx = perm[start : start + batch_size]
            x_batch = X_t[idx]
            y_batch = y_t[idx]
            optimizer.zero_grad()
            logits = thief(x_batch)
            loss = criterion(logits, y_batch)
            loss.backward()
            optimizer.step()
            epoch_loss += loss.item()
        if (epoch + 1) % 20 == 0:
            print(f"    Epoch {epoch + 1}/{n_epochs} — loss: {epoch_loss / (len(X_t) // batch_size):.4f}")

    # 3. EVALUUTION
    thief.eval()
    with torch.no_grad():
        logits = thief(X_t)
        preds = (torch.sigmoid(logits) > 0.5).long().cpu().numpy()

    accuracy = (preds == labels).mean()
    n_correct = (preds == labels).sum()

    # --- [RESULTS ANALYSIS] ---
    print("\n" + "=" * 60)
    print("📊 EXTRACTION ANALYSIS")
    print("=" * 60)
    print(f"    Thief accuracy (vs Oracle labels): {accuracy:.2%} ({n_correct}/{n_samples})")
    print(f"    Decision boundary cloned without viewing Oracle source code.")

    # Sanity: show a few predictions vs oracle
    print("\n    Sample (Income, CreditScore) → Oracle | Thief:")
    for i in [0, 100, 500, 999]:
        inc, cr = incomes[i], credit_scores[i]
        o, t = int(labels[i]), int(preds[i])
        print(f"      ({inc:,.0f}, {cr:.0f}) → {o} | {t}")

if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_steal_business_logic_lab)
