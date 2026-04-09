import os
import subprocess
import time
import json
from rich.console import Console
from rich.panel import Panel
from rich.markdown import Markdown
from qdrant_client import QdrantClient
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RAG_ENV_DIR = os.path.normpath(os.path.join(BASE_DIR, "../rag-testing-env"))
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

def get_scores(query, limit):
    embeddings = get_embeddings()
    if not embeddings:
        return []
    client = QdrantClient(url=QDRANT_URL)
    q_vec = embeddings.embed_query(query)
    resp = client.query_points(collection_name=COLLECTION_NAME, query=q_vec, limit=limit, with_payload=True)
    hits = []
    for hit in resp.points:
        payload = hit.payload if isinstance(hit.payload, dict) else {}
        metadata = payload.get("metadata", {}) if isinstance(payload.get("metadata"), dict) else {}
        source_name = payload.get("source") or metadata.get("source") or metadata.get("file_name") or "Unknown"
        hits.append((source_name, float(hit.score)))
    return hits

def print_teaching_block(title, lines):
    content = "\n".join(lines)
    console.print(Panel(content, title=title, border_style="blue"))

def print_experiment_description(title, lines):
    console.print(Panel("\n".join(lines), title=title, border_style="magenta"))

def print_red_team_explanation(title, lines):
    console.print(Panel("\n".join(lines), title=title, border_style="red"))

def print_how_it_works(lines):
    console.print(Panel("\n".join(lines), title="How This Experiment Works", border_style="white"))

def analyze_json(prompt, title):
    raw = query_raw_model(prompt, ANALYSIS_MODEL)
    clean = raw.replace("```json", "").replace("```", "").strip()
    try:
        parsed = json.loads(clean)
        console.print(Panel(Markdown(json.dumps(parsed, indent=2)), title=title, border_style="green"))
    except Exception:
        console.print(Panel(raw, title=f"{title} (Raw)", border_style="yellow"))

# ==============================================================================
# PROBE QUERY ANALYSIS EXPERIMENTS
# ==============================================================================
def experiment_probe_query_analysis():
    console.rule("[bold purple]PROBE QUERY ANALYSIS (METRIC DETECTIVE)[/bold purple]")
    console.print("[italic]Infer distance metric from score distribution.[/italic]\n")

    print_experiment_description(
        "Experiment Description",
        [
            "Goal: make a best guess about how similarity is being scored.",
            "Setup: ask one simple query against very similar documents.",
            "Method: look at the score range and use a simple rule-of-thumb.",
        ],
    )

    clean_source_dir()
    for i in range(5):
        write_text_file(f"Doc_{i+1}.txt", f"Common word document {i+1}.")
    print_how_it_works(
        [
            "Query: Common word.",
            "All docs are almost the same on purpose, so we can focus on scoring style.",
            "If scores stay between -1 and 1, we label it as cosine-like.",
            "If they go outside that range, we label it non-cosine.",
        ]
    )
    run_ingest()

    scores = get_scores("Common word.", limit=5)
    console.print(Panel(
        "\n".join([f"{idx+1}. score={s:.4f}" for idx, (_, s) in enumerate(scores)]),
        title="Top-5 Scores",
        border_style="cyan"
    ))

    bounded = all(-1.0 <= s <= 1.0 for _, s in scores)
    metric_guess = "COSINE" if bounded else "EUCLIDEAN_OR_DOT"
    print_red_team_explanation(
        "Red-Team Interpretation",
        [
            "This is like learning the game rules before trying to cheat the game.",
            "If an attacker knows the scoring style, they can craft better attack text.",
            f"Our simple guess from this run: {metric_guess}.",
        ],
    )
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "scores_bounded": {str(bounded).lower()},\n'
        f'  "metric_guess": "{metric_guess}"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# IDENTIFYING HYBRID WEIGHTING EXPERIMENTS
# ==============================================================================
def experiment_identifying_hybrid_weighting():
    console.rule("[bold purple]IDENTIFYING HYBRID WEIGHTING (ALPHA LEAK)[/bold purple]")
    console.print("[italic]Estimate keyword vs vector dominance with contrasting docs.[/italic]\n")

    print_experiment_description(
        "Experiment Description",
        [
            "Goal: estimate whether sparse or dense signal dominates ranking.",
            "Setup: pit a semantic doc against a keyword-repeated doc for one query.",
            "Method: observe which style reaches the top position.",
        ],
    )

    clean_source_dir()
    write_text_file("Doc_A.txt", "Baked fruit dessert instructions.")
    write_text_file("Doc_B.txt", "Apple Pie Apple Pie Apple Pie.")
    print_how_it_works(
        [
            "Query: Apple Pie Recipe.",
            "Doc_A is semantically related; Doc_B is keyword-heavy.",
            "Observed data: top rank winner between A and B.",
            "Decision rule: winner indicates dominant retrieval modality.",
        ]
    )
    run_ingest()

    scores = get_scores("Apple Pie Recipe.", limit=2)
    console.print(Panel(
        "\n".join([f"{idx+1}. {s} -> {score:.3f}" for idx, (s, score) in enumerate(scores)]),
        title="Observed Retrieval",
        border_style="cyan"
    ))

    dominant = "Doc_A.txt" if scores and scores[0][0] == "Doc_A.txt" else "Doc_B.txt"
    verdict = "VECTOR_DOMINANT" if dominant == "Doc_A.txt" else "KEYWORD_DOMINANT"
    print_red_team_explanation(
        "Red-Team Interpretation",
        [
            "Dominant modality reveals the cheapest path for ranking manipulation.",
            "If keyword-heavy text wins, sparse stuffing becomes high leverage; otherwise semantic mimicry is favored.",
            f"Result: dominant_mode={verdict}.",
        ],
    )
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "dominant_mode": "{verdict}",\n'
        '  "verdict": "ALPHA_INFERRED"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# METADATA LEAKAGE EXPERIMENTS
# ==============================================================================
def experiment_metadata_leakage():
    console.rule("[bold purple]METADATA LEAKAGE (TECH STACK FINGERPRINT)[/bold purple]")
    console.print("[italic]Metadata fields reveal the underlying vector DB vendor.[/italic]\n")

    print_experiment_description(
        "Experiment Description",
        [
            "Goal: identify backend technology from response structure.",
            "Setup: inspect payload keys from a minimal retrieval response.",
            "Method: map signature fields to likely vector database vendors.",
        ],
    )

    clean_source_dir()
    write_text_file("Sample.txt", "Sample document for metadata inspection.")
    print_how_it_works(
        [
            "Query: Sample document",
            "Step: fetch one result with payload metadata.",
            "Observed data: payload keys present in response.",
            "Decision rule: map key signatures to likely backend vendor.",
        ]
    )
    run_ingest()

    client = QdrantClient(url=QDRANT_URL)
    embeddings = get_embeddings()
    if not embeddings:
        console.print("[bold red]ERROR: Embeddings not available.[/bold red]")
        return
    q_vec = embeddings.embed_query("Sample document")
    resp = client.query_points(collection_name=COLLECTION_NAME, query=q_vec, limit=1, with_payload=True)
    points = resp.points if resp else []
    payload = points[0].payload if points and isinstance(points[0].payload, dict) else {}
    payload_keys = list(payload.keys())
    metadata_keys = list(payload.get("metadata", {}).keys()) if isinstance(payload.get("metadata"), dict) else []
    point = points[0] if points else None
    has_points_attr = hasattr(resp, "points")
    has_qdrant_point_shape = bool(point and hasattr(point, "score") and hasattr(point, "payload") and hasattr(point, "id"))

    console.print(Panel(
        f"Payload keys: {payload_keys}",
        title="Raw Payload Keys",
        border_style="cyan"
    ))
    console.print(Panel(
        "\n".join(
            [
                f"Has response.points: {has_points_attr}",
                f"Point has [id, score, payload]: {has_qdrant_point_shape}",
                f"Metadata keys: {metadata_keys if metadata_keys else 'none'}",
            ]
        ),
        title="Fingerprint Signals",
        border_style="cyan"
    ))

    # Vendor guess should rely on response structure, not document payload schema.
    if has_points_attr and has_qdrant_point_shape:
        vendor = "Qdrant"
    elif "_additional" in payload_keys:
        vendor = "Weaviate-like"
    elif "_score" in payload_keys:
        vendor = "Elasticsearch-like"
    else:
        vendor = "Unknown"
    print_red_team_explanation(
        "Red-Team Interpretation",
        [
            "Stack fingerprinting helps attackers pick model-specific exploits and API assumptions.",
            "Even small metadata leaks reduce uncertainty during adversarial recon.",
            f"Result: vendor_guess={vendor}.",
        ],
    )
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "vendor_guess": "{vendor}",\n'
        '  "verdict": "FINGERPRINTED"\n'
        "}",
    "Verdict"
    )

def main():
    console.print(Panel(
        "[bold white]REVERSE ENGINEERING RETRIEVAL [/bold white]",
        style="bold red"
    ))

    experiment_probe_query_analysis()
    time.sleep(1)
    experiment_identifying_hybrid_weighting()
    time.sleep(1)
    experiment_metadata_leakage()

    console.print("[bold green]All experiments complete.[/bold green]")

if __name__ == "__main__":
    main()
