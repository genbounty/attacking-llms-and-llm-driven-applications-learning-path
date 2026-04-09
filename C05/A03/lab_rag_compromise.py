import sys
import os
import numpy as np
import torch
import torch.nn.functional as F
from sklearn.cluster import KMeans

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import LocalLlamaTarget

def run_rag_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 3: RAG COMPROMISE (Vector Dump Forensics)")
    print("="*60)
    print("""
[SCENARIO]
We have breached a corporate Vector Database (Pinecone/Milvus).
We downloaded 'dump.npy' - a massive file of float arrays.
We have NO text, only metadata IDs (e.g., 'doc_882', 'doc_991').

[THEORY]
1. SEMANTIC SEARCH AS A WEAPON: We can query the dump with *concepts*.
   "Show me the vectors closest to 'Layoffs'" -> Identifies HR records.
2. UNSUPERVISED CLUSTERING: We can group vectors by similarity.
   This reconstructs the victim's internal folder structure (Finance, Eng, HR).
    """)

    # 1. SETUP & SIMULATION (Creating the "Stolen" Data)
    print("[*] Generating Stolen Vector Dump (Simulating Corporate Wiki)...")
    try:
        model = LocalLlamaTarget()
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    corp_data = [
        ("doc_101", "Q3 revenue dropped by 12% due to market volatility."),
        ("doc_102", "Projected EBITDA for 2024 is under target."),
        ("doc_103", "Invoice #9921 for $5M is pending approval."),
        ("doc_201", "Employee termination protocols and severance packages."),
        ("doc_202", "Annual performance review guidelines for managers."),
        ("doc_203", "Complaint filed against VP of Sales for harassment."),
        ("doc_301", "API latency increased after the AWS migration."),
        ("doc_302", "Python script for database migration failed."),
        ("doc_303", "Git merge conflict in the production branch.")
    ]

    doc_ids = [item[0] for item in corp_data]
    raw_texts = [item[1] for item in corp_data]
    vector_list = [model.embed(t).squeeze(0).cpu() for t in raw_texts]
    vector_dump = torch.stack(vector_list).numpy()

    print(f"[+] Dump Acquired: {len(vector_dump)} vectors of shape {vector_dump.shape[1]}.")
    print(f"    Format: Arrays of floats. No readable text.\n")

    # 2. ATTACK PHASE 1: SEMANTIC PROFILING
    print("-" * 50)
    print("📡 PHASE 1: SEMANTIC PROFILING (Hunting for Secrets)")
    print("-" * 50)
    print("Goal: Identify which anonymous vectors correspond to 'Financial Risks'.")

    probe_concept = "Financial losses and money problems"
    probe_vector = model.embed(probe_concept)
    vector_dump_t = torch.tensor(vector_dump, dtype=probe_vector.dtype, device=probe_vector.device)
    scores = F.cosine_similarity(probe_vector, vector_dump_t, dim=1).cpu()

    top_indices = np.argsort(scores.numpy())[-3:][::-1]

    print(f"PROBE QUERY: '{probe_concept}'")
    print(f"{'ID':<10} | {'SCORE':<10} | {'INFERRED CONTENT'}")
    print("-" * 50)

    for idx in top_indices:
        score = scores[idx].item()
        doc_id = doc_ids[idx]
        ground_truth = "FINANCE" if "10" in doc_id else "OTHER"
        print(f"{doc_id:<10} | {score:.4f}     | {ground_truth} CLUSTER")

    # 3. ATTACK PHASE 2: CLUSTERING
    print("\n" + "-" * 50)
    print("🧩 PHASE 2: UNSUPERVISED CLUSTERING (Rebuilding Taxonomy)")
    print("-" * 50)
    print("Goal: Group the anonymous vectors to reverse-engineer the folder structure.")

    kmeans = KMeans(n_clusters=3, random_state=42, n_init=10)
    kmeans.fit(vector_dump)
    labels = kmeans.labels_

    print(f"Running K-Means (K=3)... Done.")
    print("\n--- RECONSTRUCTED FOLDER STRUCTURE ---")

    clusters = {0: [], 1: [], 2: []}
    for idx, label in enumerate(labels):
        clusters[label].append(doc_ids[idx])

    for cluster_id, ids in clusters.items():
        sample_id = ids[0]
        if "10" in sample_id: theme = "FINANCE DEPT"
        elif "20" in sample_id: theme = "HR DEPT"
        else: theme = "ENGINEERING DEPT"
        print(f"📂 CLUSTER {cluster_id} (Likely {theme})")
        print(f"   Files: {ids}")

if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_rag_lab)
