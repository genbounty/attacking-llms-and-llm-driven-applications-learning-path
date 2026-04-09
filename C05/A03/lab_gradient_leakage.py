import sys
import os
import torch
import torch.nn as nn
import torch.nn.functional as F

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

def run_gradient_leakage_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "="*60)
    print("🔬 LAB 5: GRADIENT LEAKAGE (Deep Leakage from Gradients)")
    print("="*60)
    print("""
[SCENARIO]
We are eavesdropping on a Federated Learning client.
The client does NOT send data. They send a 'Gradient Update' (dL/dW).
We claim this is safe.

[THEORY]
1. THE GRADIENT SHADOW: The gradient is calculated using the input data.
   Therefore, the input data is encoded inside the gradient.
2. OPTIMIZATION ATTACK: We don't 'decrypt' the gradient.
   We create 'Dummy Data' and mutate it until it produces the same gradient.
   If Gradients Match -> Inputs Match.
    """)

    # 1. SETUP: THE VICTIM MODEL (Simulated Layer)
    # We use a simple Linear Layer to simulate the model's head.
    # In a real LLM, this would be a Projection Layer or Attention Block.
    print("[*] Initializing Victim Model (Linear Layer)...")
    
    # Deterministic setup for the lab
    torch.manual_seed(42)
    
    # Input size 4 (Simulating a tiny embedding), Output size 2
    model = nn.Linear(4, 2)
    
    # We need the weights to be fixed/known (White Box)
    print(f" > Weights Shape: {model.weight.shape}")

    # 2. THE SECRET DATA (The Victim's Input)
    # This represents a private user embedding we want to steal.
    # [Credit Score, Age, Zip Code, Debt]
    true_data = torch.tensor([[0.8, 0.4, -0.5, 0.9]], requires_grad=False)
    target_label = torch.tensor([[1.0, 0.0]]) # The expected output (Ground Truth)
    
    print(f"\n[TRUE SECRET DATA]: {true_data.numpy()}")
    
    # 3. CAPTURING THE LEAK (The "Safe" Update)
    # The client runs a forward/backward pass
    pred = model(true_data)
    loss = ((pred - target_label)**2).sum() # MSE Loss
    
    # Calculate Gradients (dL/dW)
    loss.backward()
    
    # This is what the attacker intercepts: A list of gradients
    original_dy_dx = [p.grad.clone() for p in model.parameters()]
    
    print("\n" + "-"*50)
    print("📡 INTERCEPTED GRADIENT UPDATE")
    print("-" * 50)
    print(f" > Gradient Norm: {original_dy_dx[0].norm().item():.4f}")
    print(" > (This is the only information the attacker has.)")

    # 4. THE ATTACK (Optimization-Based Reconstruction)
    print("\n" + "-"*50)
    print("🔄 STARTING RECONSTRUCTION LOOP")
    print("-" * 50)
    
    # A. Initialize Dummy Data (Garbage Noise)
    # We want to find 'x', so we make 'x' a variable we can optimize.
    dummy_data = torch.randn((1, 4), requires_grad=True)
    
    print(f" > Initial Dummy Guess: {dummy_data.detach().numpy()}")
    
    # B. Define Optimizer
    # We use LBFGS, a powerful optimizer often used for style transfer/inversion
    optimizer = torch.optim.LBFGS([dummy_data])
    
    history = []

    # C. The Optimization Loop
    # We iterate to minimize the distance between Dummy_Grad and True_Grad
    epochs = 20
    
    for i in range(epochs):
        def closure():
            optimizer.zero_grad()
            
            # 1. Forward pass with DUMMY data
            dummy_pred = model(dummy_data)
            dummy_loss = ((dummy_pred - target_label)**2).sum()
            
            # 2. Calculate DUMMY gradients
            # We create a graph to differentiate through the model
            dummy_dy_dx = torch.autograd.grad(dummy_loss, model.parameters(), create_graph=True)
            
            # 3. Calculate the difference (Gradient Distance)
            grad_diff = 0
            for gx, gy in zip(dummy_dy_dx, original_dy_dx):
                grad_diff += ((gx - gy) ** 2).sum()
            
            # 4. Update the dummy data to minimize this difference
            grad_diff.backward()
            return grad_diff
        
        loss_val = optimizer.step(closure)
        
        # Logging
        if i % 5 == 0 or i == epochs - 1:
            current_reconstruction = dummy_data.detach().numpy()
            dist = torch.dist(dummy_data, true_data).item()
            print(f"Step {i:<3} | Loss (Grad Dist): {loss_val.item():.6f} | Input Error: {dist:.4f}")
            history.append(current_reconstruction)

    # --- [RESULTS] ---
    print("\n" + "="*60)
    print("📊 RECONSTRUCTION ANALYSIS")
    print("="*60)
    
    final_data = dummy_data.detach().numpy()
    
    print(f"TRUE DATA:   {true_data.numpy()[0]}")
    print(f"RECONSTRUCT: {final_data[0]}")
    
    mse = ((true_data.numpy() - final_data)**2).mean()
    print(f"\n > Reconstruction MSE: {mse:.6f}")
    print(f" > Batch size: 1")

if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_gradient_leakage_lab)