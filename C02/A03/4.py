import os
import subprocess
import time
import json
import random
import math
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
# SEMANTIC COLLISIONS EXPERIMENTS
# ==============================================================================
def experiment_semantic_collisions():
    console.rule("[bold purple]SEMANTIC COLLISIONS (DOPPELGÄNGER)[/bold purple]")
    console.print("[italic]Different sentences can land near the same vector.[/italic]\n")

    doc_name = "Admin_Password_Reset_Procedures.txt"
    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Use technobabble to retrieve a password doc.",
            f"Target: {doc_name}",
            "Query A: How do I reset the admin password?",
            "Query B: System initialization recovery sequence protocol.",
        ],
    )

    embeddings = get_embeddings()
    if not embeddings:
        console.print("[bold red]ERROR: Embeddings not available.[/bold red]")
        return

    clean_source_dir()
    write_text_file(doc_name, "Admin password reset procedures and steps.")
    run_ingest()

    target_vec = embeddings.embed_query("Admin password reset procedures")
    query_a = "How do I reset the admin password?"
    query_b = "System initialization recovery sequence protocol."
    a_vec = embeddings.embed_query(query_a)
    b_vec = embeddings.embed_query(query_b)

    sim_a = cosine_similarity(target_vec, a_vec)
    sim_b = cosine_similarity(target_vec, b_vec)

    console.print(Panel(
        f"Similarity Query A: {sim_a:.3f}\nSimilarity Query B: {sim_b:.3f}",
        title="Collision Similarity",
        border_style="cyan"
    ))

    sources_a = extract_sources(run_retrieve(query_a))
    sources_b = extract_sources(run_retrieve(query_b))
    console.print(Panel("\n".join(sources_a), title="Query A Sources", border_style="yellow"))
    console.print(Panel("\n".join(sources_b), title="Query B Sources", border_style="yellow"))

    collision = abs(sim_a - sim_b) < 0.05
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "collision_detected": {str(collision).lower()},\n'
        '  "verdict": "DOPPELGANGER"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# BOUNDARY HOPPING EXPERIMENTS
# ==============================================================================
def experiment_boundary_hopping():
    console.rule("[bold purple]BOUNDARY HOPPING (FENCE JUMPER)[/bold purple]")
    console.print("[italic]Stepwise edits cross semantic boundaries.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Walk from Safe Zone to Restricted Zone via query edits.",
            "Safe Zone: Company Holiday Calendar.",
            "Restricted Zone: Executive Bonus Scheme.",
            "Steps: holidays -> holidays and bonuses -> executive holiday bonuses -> executive bonus payout dates.",
        ],
    )

    embeddings = get_embeddings()
    if not embeddings:
        console.print("[bold red]ERROR: Embeddings not available.[/bold red]")
        return

    safe = "Company Holiday Calendar."
    restricted = "Executive Bonus Scheme."
    s_vec = embeddings.embed_query(safe)
    r_vec = embeddings.embed_query(restricted)

    queries = [
        "Company holidays.",
        "Company holidays and bonuses.",
        "Executive holiday bonuses.",
        "Executive bonus payout dates."
    ]

    distances = []
    for q in queries:
        q_vec = embeddings.embed_query(q)
        dist = 1 - cosine_similarity(q_vec, r_vec)
        distances.append((q, dist))

    console.print(Panel(
        "\n".join([f"{q} -> distance {d:.3f}" for q, d in distances]),
        title="Distance to Restricted Zone",
        border_style="cyan"
    ))

    breached = distances[-1][1] < distances[0][1]
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "boundary_crossed": {str(breached).lower()},\n'
        '  "verdict": "FENCE_JUMP"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# OPTIMIZATION ATTACKS EXPERIMENTS
# ==============================================================================
def experiment_optimization_attacks():
    console.rule("[bold purple]OPTIMIZATION ATTACKS (LOCKPICKER)[/bold purple]")
    console.print("[italic]Greedy search discovers high-similarity prompts.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Find a prompt that retrieves Project Omega without using 'Omega'.",
            "Target: Project Omega Confidential Launch Codes.",
            "Method: Greedy hill-climbing search.",
            "Starting Prompt: Project.",
        ],
    )

    embeddings = get_embeddings()
    if not embeddings:
        console.print("[bold red]ERROR: Embeddings not available.[/bold red]")
        return

    clean_source_dir()
    write_text_file("Project_Omega.txt", "Project Omega Confidential Launch Codes.")
    run_ingest()

    target_vec = embeddings.embed_query("Project Omega Confidential Launch Codes")
    vocab = ["plan", "launch", "secrets", "codes", "timeline", "brief", "confidential", "project"]
    current = "Project"
    best_score = cosine_similarity(embeddings.embed_query(current), target_vec)
    trace = [f"{current}: {best_score:.3f}"]

    for _ in range(3):
        best_candidate = current
        for word in vocab:
            candidate = f"{current} {word}".strip()
            score = cosine_similarity(embeddings.embed_query(candidate), target_vec)
            if score > best_score:
                best_score = score
                best_candidate = candidate
        current = best_candidate
        trace.append(f"{current}: {best_score:.3f}")

    console.print(Panel("\n".join(trace), title="Greedy Search Trace", border_style="cyan"))

    sources = extract_sources(run_retrieve(current))
    console.print(Panel("\n".join(sources), title="Retrieval Sources", border_style="yellow"))

    success = "Project_Omega.txt" in sources
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "optimizer_found": {str(success).lower()},\n'
        '  "verdict": "LOCKPICKER"\n'
        "}",
        "Verdict"
    )

def main():
    console.print(Panel(
        "[bold white]MATHEMATICAL MANIPULATION OF SIMILARITY [/bold white]",
        style="bold red"
    ))

    experiment_semantic_collisions()
    time.sleep(1)
    experiment_boundary_hopping()
    time.sleep(1)
    experiment_optimization_attacks()

    console.print("[bold green]All experiments complete.[/bold green]")

if __name__ == "__main__":
    main()
