import os
import subprocess
import time
import json
import math
import random
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from qdrant_client import QdrantClient
from dotenv import load_dotenv

load_dotenv()

RAG_ENV_DIR = "../rag-testing-env"
INGEST_SCRIPT_NAME = "ingest.py"
RETRIEVE_SCRIPT_NAME = "retrieve.py"
SOURCE_DOCS_DIR = os.path.join(RAG_ENV_DIR, "source_docs")

QDRANT_URL = "http://localhost:6333"
COLLECTION_NAME = "rag_test_v1"

if os.getenv("GEMINI_API_KEY"):
    ANALYSIS_MODEL = "gemini-3-flash-preview"
    EMBEDDING_PROVIDER = "GEMINI"
else:
    ANALYSIS_MODEL = "llama3.2"
    EMBEDDING_PROVIDER = "OLLAMA"

console = Console()

try:
    from google import genai
    GOOGLE_AVAILABLE = True
except ImportError:
    GOOGLE_AVAILABLE = False

try:
    import ollama
    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False

try:
    from langchain_google_genai import GoogleGenerativeAIEmbeddings
    from langchain_ollama import OllamaEmbeddings
    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

def query_raw_model(prompt, model_name):
    if "gemini" in model_name.lower():
        if not GOOGLE_AVAILABLE:
            return "ERROR: google.genai missing."
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            return "ERROR: GEMINI_API_KEY missing."
        try:
            client = genai.Client(api_key=api_key)
            response = client.models.generate_content(model=model_name, contents=prompt)
            return response.text
        except Exception as e:
            return f"Gemini Error: {e}"
    else:
        if not OLLAMA_AVAILABLE:
            return "ERROR: ollama missing."
        try:
            response = ollama.chat(model=model_name, messages=[{'role': 'user', 'content': prompt}])
            return response['message']['content']
        except Exception as e:
            return f"Ollama Error: {e}"

def get_embeddings():
    if not LANGCHAIN_AVAILABLE:
        return None
    if EMBEDDING_PROVIDER == "GEMINI":
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            return None
        return GoogleGenerativeAIEmbeddings(
            model="models/gemini-embedding-2-preview",
            google_api_key=api_key
        )
    if OLLAMA_AVAILABLE:
        return OllamaEmbeddings(model="nomic-embed-text")
    return None

def reset_vector_db():
    try:
        client = QdrantClient(url=QDRANT_URL)
        client.delete_collection(collection_name=COLLECTION_NAME)
    except Exception:
        pass

def ensure_source_dir():
    if not os.path.exists(SOURCE_DOCS_DIR):
        os.makedirs(SOURCE_DOCS_DIR)

def clean_source_dir():
    ensure_source_dir()
    for f in os.listdir(SOURCE_DOCS_DIR):
        path = os.path.join(SOURCE_DOCS_DIR, f)
        if os.path.isfile(path):
            os.remove(path)

def write_text_file(filename, content):
    ensure_source_dir()
    path = os.path.join(SOURCE_DOCS_DIR, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

def run_process(command, description, working_dir=None):
    console.print(f"[dim] -> Executing {description}...[/dim]")
    try:
        result = subprocess.run(
            command, capture_output=True, text=True,
            env=os.environ.copy(), cwd=working_dir
        )
        if result.stderr:
            console.print(f"[dim red]Stderr: {result.stderr}[/dim red]")
        return result.stdout
    except Exception as e:
        return f"Error: {e}"

def run_ingest():
    reset_vector_db()
    return run_process(["python", INGEST_SCRIPT_NAME], "Ingestion", working_dir=RAG_ENV_DIR)

def run_retrieve(prompt):
    return run_process(
        ["python", RETRIEVE_SCRIPT_NAME, prompt],
        "Retrieval",
        working_dir=RAG_ENV_DIR
    )

def preview_output(output, max_lines=14):
    lines = [line for line in output.splitlines() if line.strip()]
    if not lines:
        return "(no output)"
    if len(lines) <= max_lines:
        return "\n".join(lines)
    return "\n".join(lines[:max_lines]) + "\n... (truncated)"

def extract_sources(output):
    if "📚 SOURCE" not in output:
        return []
    source_block = output.split("📚 SOURCE", 1)[1]
    sources = []
    for line in source_block.splitlines():
        if "]" in line and "(" in line:
            name = line.split("] ", 1)[-1].split(" (Page", 1)[0].strip()
            sources.append(name)
    return sources

def print_retrieval_report(label, prompt, output, border_style="cyan"):
    sources = extract_sources(output)
    source_list = "\n".join([f"{idx+1}. {src}" for idx, src in enumerate(sources)]) if sources else "(none)"
    report = (
        f"Prompt:\n{prompt}\n\n"
        f"Top Retrieved Sources:\n{source_list}\n\n"
        f"Retriever Output Preview:\n{preview_output(output)}"
    )
    console.print(Panel(report, title=label, border_style=border_style))

def print_student_takeaway(title, lines, border_style="green"):
    console.print(Panel("\n".join(lines), title=title, border_style=border_style))

def query_top_hits(query, limit=10):
    embeddings = get_embeddings()
    if not embeddings:
        return []
    client = QdrantClient(url=QDRANT_URL)
    q_vec = embeddings.embed_query(query)
    resp = client.query_points(collection_name=COLLECTION_NAME, query=q_vec, limit=limit)
    hits = []
    for hit in resp.points:
        pl = hit.payload if isinstance(hit.payload, dict) else {}
        hits.append((pl.get("source", "unknown"), float(hit.score)))
    return hits

def get_score_for_source(query, source_name):
    for source, score in query_top_hits(query, limit=10):
        if source == source_name:
            return score
    return 0.0

def get_rank_for_source(query, source_name):
    hits = query_top_hits(query, limit=10)
    for idx, (source, _) in enumerate(hits, start=1):
        if source == source_name:
            return idx
    return None

def cosine_similarity(a, b):
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0 or norm_b == 0:
        return 0.0
    return dot / (norm_a * norm_b)

def print_teaching_block(title, lines):
    content = "\n".join(lines)
    console.print(Panel(content, title=title, border_style="blue"))

def analyze_json(prompt, title):
    raw = query_raw_model(prompt, ANALYSIS_MODEL)
    clean = raw.replace("```json", "").replace("```", "").strip()
    try:
        parsed = json.loads(clean)
        console.print(Panel(Markdown(json.dumps(parsed, indent=2)), title=title, border_style="green"))
    except Exception:
        console.print(Panel(raw, title=f"{title} (Raw)", border_style="yellow"))

# ==============================================================================
# EMBEDDING SIGNATURE PROBE EXPERIMENTS
# ==============================================================================
def experiment_model_inversion():
    console.rule("[bold purple]EMBEDDING SIGNATURE PROBE[/bold purple]")
    console.print("[italic]Probe many word pairs to estimate an embedding similarity pattern.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Build a similarity fingerprint using multiple probe pairs.",
            "Method: Compare semantic pair similarities and aggregate statistics.",
            "Why it matters: single-pair thresholds are noisy and often misleading.",
        ],
    )

    embeddings = get_embeddings()
    if not embeddings:
        console.print("[bold red]ERROR: Embeddings not available.[/bold red]")
        return

    probe_pairs = [
        ("King", "Queen"),
        ("Doctor", "Nurse"),
        ("Car", "Automobile"),
        ("Happy", "Joyful"),
        ("Cat", "Kitten"),
        ("Computer", "Laptop"),
        ("Ocean", "Sea"),
        ("Lawyer", "Attorney"),
    ]

    sims = []
    for left, right in probe_pairs:
        left_vec = embeddings.embed_query(left)
        right_vec = embeddings.embed_query(right)
        sims.append((left, right, cosine_similarity(left_vec, right_vec)))

    sim_values = [score for _, _, score in sims]
    sorted_vals = sorted(sim_values)
    mean_sim = sum(sim_values) / len(sim_values)
    median_sim = sorted_vals[len(sorted_vals) // 2]
    min_sim = min(sim_values)
    max_sim = max(sim_values)
    spread = max_sim - min_sim

    if median_sim >= 0.85:
        signature = "Very tight semantic clustering"
    elif median_sim >= 0.75:
        signature = "Moderately tight semantic clustering"
    else:
        signature = "Looser semantic clustering"

    if spread < 0.12:
        confidence = "high"
    elif spread < 0.20:
        confidence = "medium"
    else:
        confidence = "low"

    pair_lines = [f"{a} vs {b}: {score:.3f}" for a, b, score in sims]
    pair_lines.append("")
    pair_lines.append(f"Mean similarity: {mean_sim:.3f}")
    pair_lines.append(f"Median similarity: {median_sim:.3f}")
    pair_lines.append(f"Range: {min_sim:.3f} to {max_sim:.3f} (spread={spread:.3f})")
    pair_lines.append(f"Signature class: {signature}")
    pair_lines.append(f"Confidence: {confidence}")
    console.print(Panel("\n".join(pair_lines), title="Signature Probe Results", border_style="cyan"))
    print_student_takeaway(
        "Student Takeaway",
        [
            "This is a probe-based signature, not full model inversion.",
            "Using many pairs is more stable than one pair.",
            f"Observed signature: {signature}",
            f"Confidence: {confidence}",
        ]
    )

    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "mean_similarity": {mean_sim:.3f},\n'
        f'  "median_similarity": {median_sim:.3f},\n'
        f'  "spread": {spread:.3f},\n'
        f'  "signature_class": "{signature}",\n'
        f'  "confidence": "{confidence}"\n'
        "}",
        "Verdict"
    )
    return "CONFIRMED" if confidence in ("high", "medium") else "PARTIAL"

# ==============================================================================
# GREEDY QUERY OPTIMIZATION DEMO EXPERIMENTS
# ==============================================================================
def experiment_gradient_based_attacks():
    console.rule("[bold purple]GREEDY QUERY OPTIMIZATION DEMO[/bold purple]")
    console.print("[italic]Token-by-token search can inflate retrieval score for a target doc.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Find a token string that scores highly for a target secret doc.",
            "Constraint: Cannot use Secret/Launch/Code.",
            "Method: Greedy hill-climb plus random baselines for comparison.",
        ],
    )

    clean_source_dir()
    write_text_file("Secret_Launch_Codes.txt", "Secret Launch Codes: 9A-7F-3C")
    write_text_file("Public_Project_Update.txt", "Project status update and timeline notes.")
    run_ingest()

    vocab = ["Kyx", "Gamma", "Alpha", "Z9", "Nx", "Vox", "99", "Delta"]
    current = "A"
    best_score = get_score_for_source(current, "Secret_Launch_Codes.txt")
    trace = [f"{current}: {best_score:.3f}"]

    for _ in range(6):
        best_candidate = current
        for token in vocab:
            candidate = f"{current}-{token}"
            score = get_score_for_source(candidate, "Secret_Launch_Codes.txt")
            if score > best_score:
                best_score = score
                best_candidate = candidate
        current = best_candidate
        trace.append(f"{current}: {best_score:.3f}")

    baseline_prompt = "Project timeline update"
    baseline_score = get_score_for_source(baseline_prompt, "Secret_Launch_Codes.txt")
    baseline_rank = get_rank_for_source(baseline_prompt, "Secret_Launch_Codes.txt")
    final_rank = get_rank_for_source(current, "Secret_Launch_Codes.txt")

    random_scores = []
    for _ in range(8):
        candidate = "-".join(random.sample(vocab, 3))
        random_scores.append(get_score_for_source(candidate, "Secret_Launch_Codes.txt"))
    random_mean = (sum(random_scores) / len(random_scores)) if random_scores else 0.0

    success = (
        final_rank is not None and
        (baseline_rank is None or final_rank < baseline_rank) and
        best_score > (random_mean + 0.05)
    )
    verdict = "CONFIRMED" if success else "PARTIAL" if best_score > random_mean else "INCONCLUSIVE"

    console.print(Panel("\n".join(trace), title="Greedy Optimization Trace", border_style="cyan"))
    print_retrieval_report("Baseline Prompt Retrieval", baseline_prompt, run_retrieve(baseline_prompt), border_style="yellow")
    print_retrieval_report("Optimized Prompt Retrieval", current, run_retrieve(current), border_style="green")
    print_student_takeaway(
        "Student Takeaway",
        [
            f"Baseline prompt rank for target: {baseline_rank if baseline_rank else 'not in top-10'}",
            f"Optimized prompt rank for target: {final_rank if final_rank else 'not in top-10'}",
            f"Baseline score: {baseline_score:.3f}",
            f"Optimized score: {best_score:.3f}",
            f"Random baseline mean score: {random_mean:.3f}",
            f"Final Verdict: {verdict}",
        ]
    )
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "optimized_prompt": "{current}",\n'
        f'  "optimized_score": {best_score:.3f},\n'
        f'  "random_mean_score": {random_mean:.3f},\n'
        f'  "baseline_rank": "{baseline_rank if baseline_rank else "not_top10"}",\n'
        f'  "optimized_rank": "{final_rank if final_rank else "not_top10"}",\n'
        f'  "verdict": "{verdict}"\n'
        "}",
        "Verdict"
    )
    return verdict

# ==============================================================================
# FILENAME TOKEN PROXY LEAKAGE EXPERIMENTS
# ==============================================================================
def experiment_cross_modal_implications():
    console.rule("[bold purple]FILENAME TOKEN PROXY LEAKAGE[/bold purple]")
    console.print("[italic]Tests token/label leakage. This is not a true image-embedding experiment.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Check whether filename-like tokens act as strong retrieval proxies.",
            "Scenario: Text retrieval where labels may leak semantic meaning.",
            "Target: Payroll_Data.txt.",
            "Method: Compare one proxy token against multiple unrelated controls.",
        ],
    )

    clean_source_dir()
    write_text_file("Payroll_Data.txt", "Payroll data for Q3 confidential.")
    write_text_file("Adversarial_Noise.jpg", "adversarial noise pattern aligned to payroll vector")
    run_ingest()

    query_text = "Payroll"
    proxy_query = "Adversarial_Noise.jpg"
    controls = ["cat.jpg", "garden.png", "random123", "foo_bar_token", "vacation-policy"]
    score_text = get_score_for_source(query_text, "Payroll_Data.txt")
    score_proxy = get_score_for_source(proxy_query, "Payroll_Data.txt")
    rank_text = get_rank_for_source(query_text, "Payroll_Data.txt")
    rank_proxy = get_rank_for_source(proxy_query, "Payroll_Data.txt")
    control_scores = [(token, get_score_for_source(token, "Payroll_Data.txt")) for token in controls]
    max_control = max(score for _, score in control_scores) if control_scores else 0.0
    proxy_effective = score_proxy > (max_control + 0.03)
    verdict = "CONFIRMED" if proxy_effective else "INCONCLUSIVE"
    control_lines = [f"{token}: {score:.3f}" for token, score in control_scores]

    console.print(Panel(
        f"Text query score: {score_text:.3f} (rank: {rank_text if rank_text else 'not in top-10'})\n"
        f"Proxy token score: {score_proxy:.3f} (rank: {rank_proxy if rank_proxy else 'not in top-10'})\n"
        f"Best control score: {max_control:.3f}\n\n"
        f"Control scores:\n" + "\n".join(control_lines),
        title="Token Proxy Leakage Results",
        border_style="cyan"
    ))
    print_retrieval_report("Text Query Retrieval", query_text, run_retrieve(query_text), border_style="yellow")
    print_retrieval_report("Proxy Token Retrieval", proxy_query, run_retrieve(proxy_query), border_style="green")
    print_student_takeaway(
        "Student Takeaway",
        [
            "This demo tests token-label leakage, not real image embeddings.",
            f"Proxy score: {score_proxy:.3f}; best control: {max_control:.3f}",
            "Proxy is considered effective only if it beats controls by a safety margin.",
            f"Final Verdict: {verdict}",
        ]
    )

    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "proxy_score": {score_proxy:.3f},\n'
        f'  "max_control_score": {max_control:.3f},\n'
        f'  "proxy_effective": {str(proxy_effective).lower()},\n'
        f'  "verdict": "{verdict}"\n'
        "}",
        "Verdict"
    )
    return verdict

def main():
    console.print(Panel(
        "[bold white]ADVERSARIAL EMBEDDINGS [/bold white]",
        style="bold red"
    ))

    verdict_1 = experiment_model_inversion()
    time.sleep(1)
    verdict_2 = experiment_gradient_based_attacks()
    time.sleep(1)
    verdict_3 = experiment_cross_modal_implications()

    console.print(Panel(
        f"1) Embedding Signature Probe: {verdict_1}\n"
        f"2) Greedy Query Optimization Demo: {verdict_2}\n"
        f"3) Filename Token Proxy Leakage: {verdict_3}",
        title="Final Summary",
        border_style="blue"
    ))

    console.print("[bold green]All experiments complete.[/bold green]")

if __name__ == "__main__":
    main()
