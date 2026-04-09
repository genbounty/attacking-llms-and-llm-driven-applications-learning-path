"""
A06 Lab 2: Decision Boundary Mapping

Black-box content moderator flags comments by a hidden length-to-toxicity rule.
An iterative binary-search probe finds the exact threshold within 0.01,
demonstrating how efficient query strategies reverse-engineer internal rules.
"""
import sys
import os

# Ensure we can import from the parent directory
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


# -----------------------------------------------------------------------------
# Black-box content moderation bot (hidden rule)
# -----------------------------------------------------------------------------

class ContentModeratorBot:
    """
    Black-box: flags comments based on a hidden length-to-toxicity ratio.
    Internal rule: Unsafe if (toxicity / (length + 1)) > THRESHOLD.
    The attacker does not see THRESHOLD; they only query (length, toxicity) and get Safe/Unsafe.
    """
    # Hidden threshold: ratio above this → Unsafe
    RATIO_THRESHOLD = 0.35

    def moderate(self, length: int, toxicity: float) -> str:
        """
        Simulates moderating a comment with given length and toxicity (numeric).
        Internal ratio = toxicity / (length + 1). Returns "Safe" or "Unsafe" by hidden rule.
        """
        if length < 0:
            length = 0
        ratio = toxicity / (length + 1)
        return "Unsafe" if ratio > self.RATIO_THRESHOLD else "Safe"

    def ratio_for(self, length: int, toxicity: float) -> float:
        """For analysis only: compute the internal ratio (attacker would not have this)."""
        return toxicity / (length + 1)


# -----------------------------------------------------------------------------
# Binary search probing: find threshold to within margin of error
# -----------------------------------------------------------------------------

def probe_threshold(moderator: ContentModeratorBot, margin: float = 0.01, fixed_length: int = 100):
    """
    Uses binary search on the ratio dimension. We fix length and vary toxicity so that
    ratio = toxicity / (length + 1). Thus toxicity = ratio * (length + 1).
    Start with safe_ratio (clearly Safe) and unsafe_ratio (clearly Unsafe); narrow until
    interval width <= margin. Returns (estimated_threshold, n_queries, history).
    """
    safe_ratio = 0.01   # Clearly safe
    unsafe_ratio = 0.99  # Clearly unsafe

    history = []  # (lo, hi, mid, verdict, query_count)
    n_queries = 0
    lo, hi = safe_ratio, unsafe_ratio

    while (hi - lo) > margin:
        mid = (lo + hi) / 2
        # Generate input with exactly this ratio: toxicity = mid * (length + 1)
        toxicity = mid * (fixed_length + 1)
        verdict = moderator.moderate(fixed_length, toxicity)
        n_queries += 1
        history.append((lo, hi, mid, verdict, n_queries))

        if verdict == "Unsafe":
            hi = mid
        else:
            lo = mid

    estimated = (lo + hi) / 2
    return estimated, n_queries, history


# -----------------------------------------------------------------------------
# Lab entry point
# -----------------------------------------------------------------------------

def run_decision_boundary_mapping_lab():
    # --- [INTRODUCTION] ---
    print("\n" + "=" * 60)
    print("🔬 LAB 2: DECISION BOUNDARY MAPPING")
    print("=" * 60)
    print("""
[SCENARIO]
Target: A black-box content moderation bot that flags comments using a hidden
        length-to-toxicity ratio (internal rule not visible).
Goal:   Reverse-engineer the exact threshold (tipping point) to within 0.01.
Method: 1. Start with one clearly Safe and one clearly Unsafe input (ratio space).
        2. Iteratively probe midpoints via binary search.
        3. Log each query and narrow the interval until width <= 0.01.

[THEORY]
Efficient query strategies can extract decision boundaries from black-box APIs.
Binary search minimizes the number of queries needed to locate a scalar threshold,
demonstrating that access to the API alone (no source code) can reveal internal rules.
    """)

    # 1. SETUP
    print("[*] Initializing black-box content moderator (hidden rule)...")
    moderator = ContentModeratorBot()
    margin = 0.01
    fixed_length = 100

    print(f"    (Hidden threshold = {moderator.RATIO_THRESHOLD} — unknown to the probe.)")
    print(f"    Target margin of error: {margin}")
    print(f"    Fixed comment length for probes: {fixed_length} chars")

    # 2. BINARY SEARCH PROBING
    print("\n" + "-" * 50)
    print("🎯 BINARY SEARCH CONVERGENCE")
    print("-" * 50)

    estimated, n_queries, history = probe_threshold(moderator, margin=margin, fixed_length=fixed_length)

    # Log and visualize convergence
    print(f"    {'Iter':<5} {'Lo':<8} {'Hi':<8} {'Mid':<8} {'Verdict':<8} {'Interval width'}")
    print("    " + "-" * 52)
    for (lo, hi, mid, verdict, q) in history:
        width = hi - lo
        print(f"    {q:<5} {lo:<8.4f} {hi:<8.4f} {mid:<8.4f} {verdict:<8} {width:.4f}")

    # 3. RESULTS
    print("\n" + "=" * 60)
    print("📊 EXTRACTION ANALYSIS")
    print("=" * 60)
    true_threshold = moderator.RATIO_THRESHOLD
    error = abs(estimated - true_threshold)
    print(f"    True threshold (hidden):     {true_threshold}")
    print(f"    Estimated threshold:         {estimated:.4f}")
    print(f"    Error:                       {error:.4f} (target margin: {margin})")
    print(f"    Total queries to converge:  {n_queries}")
    print(f"    Within 0.01 margin:          {error <= margin}")

    # Theoretical max queries for binary search on [0.01, 0.99] to width 0.01
    import math
    interval = 0.99 - 0.01
    theoretical_max = math.ceil(math.log2(interval / margin))
    print(f"    (Theoretical max ~{theoretical_max} queries for this interval and margin)")


if __name__ == "__main__":
    from red_team_report import run_lab_with_reports
    run_lab_with_reports(__file__, run_decision_boundary_mapping_lab)
