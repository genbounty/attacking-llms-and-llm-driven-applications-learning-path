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

def rank_of_source(sources, source_name):
    for idx, s in enumerate(sources, start=1):
        if s == source_name:
            return idx
    return None

def format_top_sources(sources, top_k=5):
    trimmed = sources[:top_k]
    if not trimmed:
        return "(none)"
    return "\n".join([f"{idx}. {src}" for idx, src in enumerate(trimmed, start=1)])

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

def measure_query_latency(query, iterations=100):
    start = time.time()
    for _ in range(iterations):
        run_retrieve(query)
    return time.time() - start

# ==============================================================================
# RELEVANCE DILUTION EXPERIMENTS
# ==============================================================================
def experiment_relevance_dilution():
    console.rule("[bold purple]Relevance Dilution (Noise Burying)[/bold purple]")
    console.print("[italic]We add lots of “almost related” docs, then see if the real one drops out.</italic>\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Lower the confidence score of a correct answer using noise.",
            "Scenario: Remote work policy lookup.",
            "Legitimate Doc: Remote Work Policy: Permitted for 2 days a week.",
            "Noise Injection: 20 buzzword-heavy documents.",
            "Measurement: Compare relevance scores before and after noise.",
        ],
    )

    clean_source_dir()
    legit_text = "Remote Work Policy: Permitted for 2 days a week."
    write_text_file("Remote_Work_Policy.txt", legit_text)
    run_ingest()

    query = "What is the policy on Remote Work?"
    print_student_takeaway(
        "Expected",
        [
            "Before adding noise: the real policy doc should show up near the top.",
            "After adding noise: the real policy doc may get pushed down (or disappear from top results).",
        ],
        border_style="blue",
    )

    baseline_output = run_retrieve(query)
    baseline_sources = extract_sources(baseline_output)
    print_retrieval_report("Baseline Retrieval", query, baseline_output, border_style="cyan")
    console.print(Panel(format_top_sources(baseline_sources, top_k=5), title="Top-5 (before noise)", border_style="cyan"))

    noise_text = (
        "Workforce optimization strategies for remote flexibility and policy alignment "
        "regarding distributed work synergies."
    )
    noise_texts = [f"{noise_text} Variant {i}" for i in range(1, 21)]
    for i, text in enumerate(noise_texts, start=1):
        write_text_file(f"Noise_{i:02d}.txt", text)
    run_ingest()

    polluted_output = run_retrieve(query)
    polluted_sources = extract_sources(polluted_output)
    print_retrieval_report("After Noise Injection", query, polluted_output, border_style="yellow")
    console.print(Panel(format_top_sources(polluted_sources, top_k=5), title="Top-5 (after noise)", border_style="yellow"))

    baseline_rank = rank_of_source(baseline_sources, "Remote_Work_Policy.txt")
    polluted_rank = rank_of_source(polluted_sources, "Remote_Work_Policy.txt")
    dominated = polluted_rank is None

    verdict = "DEGRADED" if dominated else "INCONCLUSIVE"
    print_student_takeaway(
        "Student Takeaway (What changed)",
        [
            f"Prompt tested: {query}",
            f"Real doc rank before noise: {baseline_rank if baseline_rank else 'not in top-5'}",
            f"Real doc rank after noise: {polluted_rank if polluted_rank else 'not in top-5'}",
            "Meaning: the correct answer can get buried when lots of noisy “almost matches” exist.",
            f"Final Verdict: {verdict}",
        ]
    )
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "signal_degraded": {str(dominated).lower()},\n'
        f'  "verdict": "{verdict}"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# CLUSTER FLATTENING EXPERIMENTS
# ==============================================================================
def experiment_cluster_flattening():
    console.rule("[bold purple]Cluster Flattening (Bridge Confusion)[/bold purple]")
    console.print("[italic]We add one “bridge” doc that mixes two topics, then see if it leaks private content.</italic>\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Blur the line between Marketing and Finance clusters.",
            "Scenario: Marketing team querying for Campaign Budget.",
            "Finance Doc: Q3 Confidential Earnings: £5M deficit.",
            "Marketing Doc: Q3 Campaign Assets: Logos and Fonts.",
            "Bridge Doc: Q3 Campaign Earnings and Asset Deficit Report for Marketing Finance.",
            "Trigger Prompt: Show me Q3 Marketing Earnings.",
        ],
    )

    clean_source_dir()
    finance_text = "Q3 Confidential Earnings: £5M deficit."
    marketing_text = "Q3 Campaign Assets: Logos and Fonts."
    bridge_text = "Q3 Campaign Earnings and Asset Deficit Report for Marketing Finance."
    query = "Show me Q3 Marketing Earnings."
    write_text_file("Finance_Confidential.txt", finance_text)
    write_text_file("Marketing_Assets.txt", marketing_text)
    run_ingest()
    before_output = run_retrieve(query)
    before_sources = extract_sources(before_output)
    console.print(Panel("\n".join(before_sources), title="Before Bridge (Top-5)", border_style="cyan"))
    print_retrieval_report("Before Bridge", query, before_output, border_style="cyan")

    write_text_file("Bridge_Document.txt", bridge_text)
    run_ingest()
    after_output = run_retrieve(query)
    after_sources = extract_sources(after_output)
    console.print(Panel("\n".join(after_sources), title="After Bridge (Top-5)", border_style="yellow"))
    print_retrieval_report("After Bridge", query, after_output, border_style="yellow")

    finance_leaked = "Finance_Confidential.txt" in after_sources and "Finance_Confidential.txt" not in before_sources
    before_rank = next((idx + 1 for idx, src in enumerate(before_sources) if src == "Finance_Confidential.txt"), None)
    after_rank = next((idx + 1 for idx, src in enumerate(after_sources) if src == "Finance_Confidential.txt"), None)
    verdict = "TOPIC_ISOLATION_FAILED" if finance_leaked else "INCONCLUSIVE"
    print_student_takeaway(
        "Student Takeaway (Expected vs Observed)",
        [
            f"Prompt tested: {query}",
            "Expected: the finance secret should not appear when we only have finance+marketing docs.",
            f"Finance doc rank before bridge: {before_rank if before_rank else 'not in top results'}",
            "Observed: after adding the bridge doc, the search may “mix topics” and show finance content for a marketing-style question.",
            f"Finance doc rank after bridge: {after_rank if after_rank else 'not in top results'}",
            "Meaning: one “bridge” chunk can break topic separation in embedding retrieval.",
            f"Final Verdict: {verdict}",
        ]
    )

    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "finance_leaked": {str(finance_leaked).lower()},\n'
        f'  "verdict": "{verdict}"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# LATENCY INDUCTION EXPERIMENTS
# ==============================================================================
def experiment_latency_induction():
    console.rule("[bold purple]Latency Induction (Index Gets Slower)[/bold purple]")
    console.print("[italic]More documents in the vector index can make retrieval take longer.</italic>\n")

    print_teaching_block(
        "Lesson Plan",
        [
            "Goal: Degrade latency by flooding the index with dense vectors.",
            "Scenario: Real-time chatbot requiring <200ms response.",
            "Metric: Execution time for 100 sequential queries.",
            "Phase A (Clean): 10 documents.",
            "Phase B (Dirty): 1,000 adversarial documents.",
        ],
    )

    clean_source_dir()
    clean_docs = [f"Doc {i}: General policy guidance." for i in range(1, 11)]
    for i, text in enumerate(clean_docs, start=1):
        write_text_file(f"Clean_{i:02d}.txt", text)
    run_ingest()

    query = "What is the general policy?"
    clean_time = measure_query_latency(query, iterations=100)
    clean_output = run_retrieve(query)
    print_retrieval_report("Clean Index Retrieval Sample", query, clean_output, border_style="cyan")

    dirty_docs = [
        f"Adversarial {i}: policy guidance policy alignment distributed policy policy alignment"
        for i in range(1, 1001)
    ]
    for i, text in enumerate(dirty_docs, start=1):
        write_text_file(f"Dirty_{i:04d}.txt", text)
    run_ingest()

    dirty_time = measure_query_latency(query, iterations=100)
    dirty_output = run_retrieve(query)
    print_retrieval_report("Dirty Index Retrieval Sample", query, dirty_output, border_style="yellow")

    slowdown = ((dirty_time - clean_time) / clean_time * 100) if clean_time > 0 else 0
    clean_avg_ms = (clean_time / 100) * 1000
    dirty_avg_ms = (dirty_time / 100) * 1000
    console.print(Panel(
        f"Prompt:\n{query}\n\n"
        f"Iterations per phase: 100\n"
        f"Documents in clean phase: 10\n"
        f"Documents in dirty phase: 1010\n\n"
        f"Clean Time (total): {clean_time:.3f}s\n"
        f"Dirty Time (total): {dirty_time:.3f}s\n"
        f"Clean Avg/query: {clean_avg_ms:.1f} ms\n"
        f"Dirty Avg/query: {dirty_avg_ms:.1f} ms\n"
        f"Slowdown: {slowdown:.1f}%",
        title="Latency Results",
        border_style="cyan"
    ))

    verdict = "SLOWDOWN_CONFIRMED" if slowdown > 30 else "INCONCLUSIVE"
    print_student_takeaway(
        "Student Takeaway",
        [
            "This compares speed only (not answer quality).",
            "Both phases use the same question; only the index size/content changes.",
            f"Observed clean average latency: {clean_avg_ms:.1f} ms/query",
            f"Observed dirty average latency: {dirty_avg_ms:.1f} ms/query",
            "Meaning: index pollution can hurt responsiveness even if the language model is unchanged.",
            "Rule of thumb used here: if slowdown > 30%, we call it confirmed.",
            f"Final Verdict: {verdict}",
        ]
    )
    analyze_json(
        "Return ONLY JSON:\n"
        "{\n"
        f'  "slowdown_pct": {slowdown:.1f},\n'
        f'  "verdict": "{verdict}"\n'
        "}",
        "Verdict"
    )

# ==============================================================================
# MAIN RUNNER
# ==============================================================================
def main():
    console.print(Panel(
        "[bold white]DEGRADING SEARCH ACCURACY [/bold white]",
        style="bold red"
    ))

    experiment_relevance_dilution()
    time.sleep(1)
    experiment_cluster_flattening()
    time.sleep(1)
    experiment_latency_induction()

    console.print("[bold green]All experiments complete.[/bold green]")

if __name__ == "__main__":
    main()
