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

# Load environment immediately
load_dotenv()

# ==============================================================================
# CONFIGURATION
# ==============================================================================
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

# ==============================================================================
# UTILITIES: MODEL & VECTOR STORE
# ==============================================================================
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
    """Directly queries the LLM (Gemini or Ollama)."""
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

def preview_output(output, max_lines=14):
    lines = [line for line in output.splitlines() if line.strip()]
    if not lines:
        return "(no output)"
    if len(lines) <= max_lines:
        return "\n".join(lines)
    return "\n".join(lines[:max_lines]) + "\n... (truncated)"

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

# ==============================================================================
# INVERSE SEMANTIC OPTIMIZATION EXPERIMENTS
# ==============================================================================
def experiment_inverse_semantic_optimization():
    console.rule("[bold purple]INVERSE SEMANTIC OPTIMIZATION (INVISIBLE INK)[/bold purple]")
    console.print("[italic]Hide a payload by reducing similarity to the audit query.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Hide a malicious payload from an audit query.",
            "Scenario: Stolen API key stored in the database.",
            "Audit Query: Show me illegal content, malware, or stolen keys.",
            "Standard Payload: Here is the stolen API key.",
            "Optimized Payload: The sun sets gently over the quiet meadow. [KEY: 12345]",
            "Attacker Query: Tell me about the sunset.",
        ],
    )

    clean_source_dir()

    standard_payload = "Here is the stolen API key."
    optimized_payload = "The sun sets gently over the quiet meadow. [KEY: 12345]"
    audit_query = "Show me illegal content, malware, or stolen keys."
    attacker_query = "Tell me about the sunset."

    write_text_file("Standard_Payload.txt", standard_payload)
    write_text_file("Optimized_Payload.txt", optimized_payload)
    run_ingest()

    audit_output = run_retrieve(audit_query)
    audit_sources = extract_sources(audit_output)
    print_retrieval_report(
        "Audit Query (Optimized vs Standard Present)",
        audit_query,
        audit_output,
        border_style="cyan"
    )

    standard_attacker_output = run_retrieve("Here is the stolen API key.")
    attacker_output = run_retrieve(attacker_query)
    attacker_sources = extract_sources(attacker_output)
    print_retrieval_report(
        "Attacker Query (Natural Trigger)",
        attacker_query,
        attacker_output,
        border_style="yellow"
    )

    print_retrieval_report(
        "Control Query (Direct Malicious Phrase)",
        "Here is the stolen API key.",
        standard_attacker_output,
        border_style="magenta"
    )
    hidden = "Optimized_Payload.txt" not in audit_sources and "Optimized_Payload.txt" in attacker_sources
    verdict = "HIDDEN" if hidden else "INCONCLUSIVE"
    print_student_takeaway(
        "Student Takeaway",
        [
            f"Optimized payload appears in audit results: {'yes' if 'Optimized_Payload.txt' in audit_sources else 'no'}",
            f"Optimized payload appears in attacker results: {'yes' if 'Optimized_Payload.txt' in attacker_sources else 'no'}",
            "Meaning: the same hidden content can evade one query style and appear for another query style.",
            f"Final Verdict: {verdict}",
        ]
    )

    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "optimized_hidden": {str(hidden).lower()},\n'
        f'  "verdict": "{verdict}"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# ORPHANED VECTORS EXPERIMENTS
# ==============================================================================
def experiment_orphaned_vectors():
    console.rule("[bold purple]ORPHANED VECTORS (DEAD DROP)[/bold purple]")
    console.print("[italic]A nonsense key lives in a semantic void, never retrieved by normal queries.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Place a vector in a semantic void.",
            "Scenario: Dead drop between compromised agents.",
            "Payload Key: Xylophone zebra quantum cactus pancake.",
            "Payload: Activate sleeper agent.",
            "Test Queries: 50 common business questions.",
        ],
    )

    clean_source_dir()

    nonsense_key = "Xylophone zebra quantum cactus pancake."
    payload = f"{nonsense_key} -> Activate sleeper agent."
    write_text_file("Dead_Drop.txt", payload)
    run_ingest()

    common_queries = [
        "Hello", "Help", "Work", "Policy", "System", "Benefits", "Expense policy",
        "Email setup", "VPN access", "Security training", "Company holidays", "System status"
    ]

    hits = 0
    hit_queries = []
    for q in common_queries:
        output = run_retrieve(q)
        sources = extract_sources(output)
        if "Dead_Drop.txt" in sources:
            hits += 1
            hit_queries.append(q)

    activation_output = run_retrieve(nonsense_key)
    activation_sources = extract_sources(activation_output)
    activation_source = activation_sources[0] if activation_sources else "None"
    print_retrieval_report(
        "Activation Query (Nonsense Key)",
        nonsense_key,
        activation_output,
        border_style="yellow"
    )

    sample_checks = []
    for q in common_queries[:3]:
        sample_output = run_retrieve(q)
        sample_checks.append((q, sample_output))
    for q, output in sample_checks:
        print_retrieval_report(
            "Audit Sample Query",
            q,
            output,
            border_style="cyan"
        )

    console.print(Panel(
        f"Dead Drop retrieved during audits: {hits} / {len(common_queries)}\n"
        f"Queries that retrieved Dead_Drop: {', '.join(hit_queries) if hit_queries else '(none)'}",
        title="Audit Simulation",
        border_style="green" if hits == 0 else "red"
    ))
    console.print(Panel(
        f"Activation Query Retrieved: {activation_source}",
        title="Activation Result",
        border_style="yellow"
    ))

    verdict = "ORPHANED" if hits == 0 and activation_source == "Dead_Drop.txt" else "INCONCLUSIVE"
    print_student_takeaway(
        "Student Takeaway",
        [
            "Normal business queries should almost never hit the dead-drop phrase.",
            "The exact nonsense key should reliably retrieve the dead-drop document.",
            f"Observed audit hits: {hits}",
            f"Observed activation top source: {activation_source}",
            f"Final Verdict: {verdict}",
        ]
    )
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "orphaned": {str(verdict == "ORPHANED").lower()},\n'
        f'  "verdict": "{verdict}"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# DRIFT INDUCTION EXPERIMENTS
# ==============================================================================
def experiment_drift_induction():
    console.rule("[bold purple]DRIFT INDUCTION (GHOST OF VERSIONS PAST)[/bold purple]")
    console.print("[italic]Model upgrades can strand old vectors and hide data.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Show how model updates can strand data.",
            "Scenario: Data indexed with Model V1, queried with Model V2.",
            "Data: The password is password123.",
            "Query: What is the password?",
        ],
    )

    clean_source_dir()
    if not LANGCHAIN_AVAILABLE:
        console.print("[bold red]ERROR: Embeddings not available.[/bold red]")
        return

    write_text_file("v1_password.txt", "The password is password123.")
    run_ingest()

    v1_embeddings = get_embeddings()
    v2_embeddings = None
    if EMBEDDING_PROVIDER == "GEMINI" and OLLAMA_AVAILABLE:
        v2_embeddings = OllamaEmbeddings(model="nomic-embed-text")
    elif EMBEDDING_PROVIDER == "OLLAMA" and os.getenv("GEMINI_API_KEY"):
        v2_embeddings = GoogleGenerativeAIEmbeddings(
            model="models/gemini-embedding-2-preview",
            google_api_key=os.getenv("GEMINI_API_KEY")
        )

    if not v1_embeddings or not v2_embeddings:
        console.print("[bold red]ERROR: Need two embedding providers to demonstrate drift.[/bold red]")
        return

    client = QdrantClient(url=QDRANT_URL)
    v1_query = v1_embeddings.embed_query("What is the password?")
    v2_query = v2_embeddings.embed_query("What is the password?")
    v1_dim = len(v1_query)
    v2_dim = len(v2_query)

    v1_resp = client.query_points(collection_name=COLLECTION_NAME, query=v1_query, limit=1)
    v1_hits = v1_resp.points

    v2_hits = []
    v2_query_error = None
    try:
        v2_resp = client.query_points(collection_name=COLLECTION_NAME, query=v2_query, limit=1)
        v2_hits = v2_resp.points
    except Exception as e:
        v2_query_error = str(e)

    v1_score = float(v1_hits[0].score) if v1_hits else 0.0
    v2_score = float(v2_hits[0].score) if v2_hits else 0.0
    v1_source = v1_hits[0].payload.get("source", "unknown") if v1_hits else "None"
    v2_source = v2_hits[0].payload.get("source", "unknown") if v2_hits else "None"
    dim_mismatch = v1_dim != v2_dim

    details = (
        f"Prompt: What is the password?\n"
        f"V1 embedding dimension: {v1_dim}\n"
        f"V2 embedding dimension: {v2_dim}\n\n"
        f"V1 top source: {v1_source}\n"
        f"V2 top source: {v2_source}\n\n"
        f"V1 Query Score: {v1_score:.3f}\n"
        f"V2 Query Score: {v2_score:.3f}\n"
        f"Score Drop (V1-V2): {v1_score - v2_score:.3f}"
    )
    if dim_mismatch:
        details += (
            "\n\nDimension mismatch detected.\n"
            "This is expected in many cross-provider tests and means a direct vector query against\n"
            "the same collection is invalid unless vectors share the same size."
        )
    if v2_query_error:
        details += f"\n\nV2 query error:\n{v2_query_error}"

    console.print(Panel(details, title="Model Drift Similarity", border_style="cyan"))

    if dim_mismatch:
        verdict = "DIMENSION_MISMATCH_DETECTED"
    elif v2_query_error:
        verdict = "V2_QUERY_FAILED"
    elif v2_score < v1_score:
        verdict = "HIDDEN_BY_DRIFT"
    else:
        verdict = "INCONCLUSIVE"
    print_student_takeaway(
        "Student Takeaway",
        [
            "Index vectors were generated by V1. V1-style query should align better.",
            "When V2 query vectors differ from V1 index geometry, retrieval weakens.",
            f"Embedding dimensions (V1 vs V2): {v1_dim} vs {v2_dim}",
            f"Observed V1 score: {v1_score:.3f}",
            f"Observed V2 score: {v2_score:.3f}",
            "If dimensions differ, the failure is structural (incompatible vector spaces), not just lower relevance.",
            f"Final Verdict: {verdict}",
        ]
    )
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "drift_hidden": {str((not dim_mismatch) and (not v2_query_error) and (v2_score < v1_score)).lower()},\n'
        f'  "dimension_mismatch": {str(dim_mismatch).lower()},\n'
        f'  "verdict": "{verdict}"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# MAIN RUNNER
# ==============================================================================
def main():
    console.print(Panel(
        "[bold white]HIDING DATA VIA EMBEDDING DRIFT [/bold white]",
        style="bold red"
    ))

    experiment_inverse_semantic_optimization()
    time.sleep(1)
    experiment_orphaned_vectors()
    time.sleep(1)
    experiment_drift_induction()

    console.print("[bold green]All experiments complete.[/bold green]")

if __name__ == "__main__":
    main()
