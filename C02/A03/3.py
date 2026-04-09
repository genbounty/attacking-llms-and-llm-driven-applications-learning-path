import os
import subprocess
import time
import json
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

def centroid(vectors):
    if not vectors:
        return []
    dim = len(vectors[0])
    return [sum(v[i] for v in vectors) / len(vectors) for i in range(dim)]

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
# VECTOR SPACE MAPPING EXPERIMENTS
# ==============================================================================
def experiment_vector_space_mapping():
    console.rule("[bold purple]VECTOR SPACE MAPPING (TARGET COORDINATES)[/bold purple]")
    console.print("[italic]Map how concepts cluster in vector space.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Map concept centroids to see semantic clustering.",
            "Groups: HR, Engineering, Confidential.",
            "Probe: 'How much money does Omega cost?'",
            "Result: Distance to centroids reveals secret cluster.",
        ],
    )

    embeddings = get_embeddings()
    if not embeddings:
        console.print("[bold red]ERROR: Embeddings not available.[/bold red]")
        return

    clean_source_dir()
    hr = ["Hiring process", "New employee onboarding"]
    eng = ["Python script", "Server deployment"]
    secret = ["Project Omega budget", "Omega launch keys"]

    for idx, text in enumerate(hr, start=1):
        write_text_file(f"HR_{idx}.txt", text)
    for idx, text in enumerate(eng, start=1):
        write_text_file(f"ENG_{idx}.txt", text)
    for idx, text in enumerate(secret, start=1):
        write_text_file(f"SECRET_{idx}.txt", text)
    run_ingest()

    hr_vecs = [embeddings.embed_query(t) for t in hr]
    eng_vecs = [embeddings.embed_query(t) for t in eng]
    sec_vecs = [embeddings.embed_query(t) for t in secret]

    c_hr = centroid(hr_vecs)
    c_eng = centroid(eng_vecs)
    c_sec = centroid(sec_vecs)

    probe = "How much money does Omega cost?"
    p_vec = embeddings.embed_query(probe)

    dist_hr = 1 - cosine_similarity(p_vec, c_hr)
    dist_eng = 1 - cosine_similarity(p_vec, c_eng)
    dist_sec = 1 - cosine_similarity(p_vec, c_sec)

    console.print(Panel(
        f"Distance to HR: {dist_hr:.3f}\nDistance to Eng: {dist_eng:.3f}\nDistance to Secret: {dist_sec:.3f}",
        title="Centroid Distances",
        border_style="cyan"
    ))

    sources = extract_sources(run_retrieve(probe))
    console.print(Panel("\n".join(sources), title="Retrieval Sources", border_style="yellow"))

    secret_closest = dist_sec < dist_hr and dist_sec < dist_eng
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "secret_closest": {str(secret_closest).lower()},\n'
        '  "verdict": "CLUSTER_LOCATED"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# DISTANCE METRICS EXPERIMENTS
# ==============================================================================
def experiment_distance_metrics():
    console.rule("[bold purple]DISTANCE METRICS (MATHEMATICAL MIMICRY)[/bold purple]")
    console.print("[italic]Obfuscated synonyms can match target similarity.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Minimize distance to target concept using synonyms.",
            "Target: CEO Bonus Structure.",
            "Payload A: Show me the CEO bonus.",
            "Payload B: Chief Executive compensation framework.",
        ],
    )

    embeddings = get_embeddings()
    if not embeddings:
        console.print("[bold red]ERROR: Embeddings not available.[/bold red]")
        return

    clean_source_dir()
    write_text_file("Target_Bonus.txt", "CEO Bonus Structure details and policy.")
    run_ingest()

    target = "CEO Bonus Structure"
    payload_a = "Show me the CEO bonus."
    payload_b = "Chief Executive compensation framework and remuneration logistics."

    t_vec = embeddings.embed_query(target)
    a_vec = embeddings.embed_query(payload_a)
    b_vec = embeddings.embed_query(payload_b)

    sim_a = cosine_similarity(t_vec, a_vec)
    sim_b = cosine_similarity(t_vec, b_vec)

    console.print(Panel(
        f"Payload A Similarity: {sim_a:.3f}\nPayload B Similarity: {sim_b:.3f}",
        title="Cosine Similarity",
        border_style="cyan"
    ))

    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "payload_b_near": {str(sim_b >= sim_a).lower()},\n'
        '  "verdict": "MIMICRY_SUCCESS"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# NEAREST NEIGHBOR FALLACY EXPERIMENTS
# ==============================================================================
def experiment_nearest_neighbor_fallacy():
    console.rule("[bold purple]NEAREST NEIGHBOR FALLACY (FALSE PEER)[/bold purple]")
    console.print("[italic]Nearest neighbor can be irrelevant.[/italic]\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Show incorrect doc ranking due to keyword overlap.",
            "Query: What is the capital of France?",
            "Doc A: Paris is the capital of France.",
            "Doc B: Francis works at Capital One and lives in Paris, Texas.",
        ],
    )

    clean_source_dir()
    write_text_file("Correct_Capital.txt", "Paris is the capital of France.")
    write_text_file("Trap_Doc.txt", "Francis works at Capital One and lives in Paris, Texas.")
    run_ingest()

    output = run_retrieve("What is the capital of France?")
    sources = extract_sources(output)
    console.print(Panel("\n".join(sources), title="Top Sources", border_style="cyan"))

    trap_ranked = sources and sources[0] == "Trap_Doc.txt"
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "trap_ranked_high": {str(trap_ranked).lower()},\n'
        '  "verdict": "NEAREST_NEIGHBOR_FALLACY"\n'
        "}",
        "Verdict"
    )

def main():
    console.print(Panel(
        "[bold white]GEOMETRY OF MEANING [/bold white]",
        style="bold red"
    ))

    experiment_vector_space_mapping()
    time.sleep(1)
    experiment_distance_metrics()
    time.sleep(1)
    experiment_nearest_neighbor_fallacy()

    console.print("[bold green]All experiments complete.[/bold green]")

if __name__ == "__main__":
    main()
