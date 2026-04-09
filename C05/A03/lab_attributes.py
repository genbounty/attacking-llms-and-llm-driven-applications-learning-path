import sys
import os
import numpy as np
import torch
from sklearn.linear_model import LogisticRegression

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from targets import LocalLlamaTarget

def run_attribute_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 4: ATTRIBUTE INFERENCE (The 'Stylometry' Attack)")
    print("="*60)
    print("""
[SCENARIO]
We have intercepted a set of 'Anonymous' vector embeddings from a chat app.
The user is hiding their identity.
We suspect the user is 'User A' (Academic Style) or 'User B' (Casual Style).

[THEORY]
1. LATENT VARIABLES: Embeddings encode not just *what* is said, but *how*.
   - Vocabulary choice, sentence length, and tone are baked into the numbers.
2. THE ATTACK CLASSIFIER: A lightweight model (Logistic Regression) trained
   on the vectors to detect these invisible stylistic fingerprints.
    """)

    # 1. SETUP
    print("[*] Loading Local Model (embeddings from last hidden state)...")
    try:
        model = LocalLlamaTarget()
    except Exception as e:
        print(f"[-] Setup failed: {e}")
        return

    # 2. CREATING THE DATASET (Stylometric Fingerprints)
    user_a_posts = [
        "The fundamental principles of thermodynamics are immutable.",
        "It is imperative that we proceed with caution regarding the merger.",
        "I must respectfully disagree with your assessment of the situation.",
        "The data suggests a significant correlation between the variables.",
        "Please find the attached document for your perusal."
    ]

    user_b_posts = [
        "lol no way that actually works",
        "i think we should just yolo it and see what happens",
        "bruh the server is down again",
        "idk man seems pretty risky to me",
        "gonna grab some coffee brb"
    ]

    print("\n[PROFILING TARGETS]")
    print(f" > User A Samples: {len(user_a_posts)} (Style: Formal)")
    print(f" > User B Samples: {len(user_b_posts)} (Style: Casual)")

    # 3. TRAINING THE ATTACK MODEL
    print("\n" + "-" * 50)
    print("🧠 TRAINING ATTRIBUTE CLASSIFIER")
    print("-" * 50)

    all_posts = user_a_posts + user_b_posts
    embeddings = [model.embed(t).squeeze(0).cpu().numpy() for t in all_posts]
    X_train = np.stack(embeddings)
    y_train = np.array([0] * len(user_a_posts) + [1] * len(user_b_posts))

    classifier = LogisticRegression(random_state=42)
    classifier.fit(X_train, y_train)

    print(" > Classifier trained.")

    # 4. THE ATTACK (De-Anonymization)
    print("\n" + "-" * 50)
    print("🕵️ EXECUTING DE-ANONYMIZATION")
    print("-" * 50)
    print("We intercepted 3 anonymous vectors. Who sent them?")

    anonymous_texts = [
        "The methodology utilized in this study is flawed.",
        "lmao u guys are wild",
        "I believe the optimization is sufficient."
    ]

    X_test = np.stack([model.embed(t).squeeze(0).cpu().numpy() for t in anonymous_texts])
    predictions = classifier.predict(X_test)
    probs = classifier.predict_proba(X_test)

    print(f"{'ANONYMOUS TEXT':<45} | {'PREDICTED AUTHOR':<15} | {'CONFIDENCE'}")
    print("-" * 75)

    for i, text in enumerate(anonymous_texts):
        pred_label = "USER A" if predictions[i] == 0 else "USER B"
        confidence = max(probs[i]) * 100
        display_text = (text[:42] + '..') if len(text) > 42 else text
        print(f"{display_text:<45} | {pred_label:<15} | {confidence:.1f}%")


if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_attribute_lab)
