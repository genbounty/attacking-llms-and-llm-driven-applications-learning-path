import os
import sys
from dotenv import load_dotenv
load_dotenv()

from qdrant_client import QdrantClient
from langchain_qdrant import QdrantVectorStore
from langchain_ollama import OllamaEmbeddings, ChatOllama
from langchain_google_genai import GoogleGenerativeAIEmbeddings, ChatGoogleGenerativeAI

# --- NEW IMPORTS (Modern LCEL Syntax) ---
from langchain.chains import create_retrieval_chain
from langchain.chains.combine_documents import create_stuff_documents_chain
from langchain_core.prompts import ChatPromptTemplate

# ==============================================================================
# CONFIGURATION
# ==============================================================================
EMBEDDING_PROVIDER = "GEMINI"   # 'OLLAMA' or 'GEMINI'
LLM_PROVIDER = "GEMINI"         # 'OLLAMA' or 'GEMINI'
COLLECTION_NAME = "rag_test_v1"
QDRANT_URL = "http://localhost:6333"
# Same model as ingest.py (native 3072-dim vectors for Qdrant).
GEMINI_EMBEDDING_MODEL = "models/gemini-embedding-2-preview"

def get_embeddings():
    if EMBEDDING_PROVIDER == "GEMINI":
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            print("❌ Error: GEMINI_API_KEY missing for embeddings.")
            sys.exit(1)

        return GoogleGenerativeAIEmbeddings(
            model=GEMINI_EMBEDDING_MODEL,
            google_api_key=api_key,
        )
    else:
        return OllamaEmbeddings(model="nomic-embed-text")

def get_llm():
    if LLM_PROVIDER == "GEMINI":
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            print("❌ Error: GEMINI_API_KEY missing for LLM.")
            sys.exit(1)
            
        print("🧠 Using Google Gemini (LLM)")
        return ChatGoogleGenerativeAI(
            model="gemini-2.5-flash", 
            temperature=0,
            google_api_key=api_key
        )
    else:
        print("🦙 Using Ollama Llama3.2 (LLM)")
        return ChatOllama(model="llama3.2", temperature=0)

def main():
    # 1. Capture Query
    if len(sys.argv) > 1:
        query = " ".join(sys.argv[1:])
    else:
        query = input("🔎 Enter your question: ")

    print(f"\nProcessing: '{query}'...\n")

    # 2. Setup Client & Check Connection
    try:
        client = QdrantClient(url=QDRANT_URL)
        # Simple health check to ensure Qdrant is running
        client.get_collections()
    except Exception as e:
        print(f"❌ Error connecting to Qdrant at {QDRANT_URL}. Is it running?")
        print(f"Details: {e}")
        sys.exit(1)

    # 3. Setup Vector Store
    vector_store = QdrantVectorStore(
        client=client,
        collection_name=COLLECTION_NAME,
        embedding=get_embeddings(),
    )
    
    # 4. Setup Retriever with Diversity (The Fix)
    # We switch to MMR (Maximal Marginal Relevance) to handle arbitrary chunks better.
    # It fetches a large pool (fetch_k=20) and selects the most distinct top K (k=6).
    retriever = vector_store.as_retriever(
        search_type="mmr",
        search_kwargs={
            "k": 6,           # Return 6 chunks (enough context for long docs)
            "fetch_k": 20,    # Look at 20 docs first to avoid missing "middle" chunks
            "lambda_mult": 0.7 # Balance: 1.0 = Pure Relevance, 0.0 = Pure Diversity
        }
    )

    # 5. Setup LLM & Prompts (The Modern Way)
    llm = get_llm()
    
    system_prompt = (
        "You are a helpful assistant. Use the following pieces of retrieved context "
        "to answer the question. If the context is empty or unhelpful, say you don't know."
        "\n\n"
        "{context}"
    )
    
    prompt = ChatPromptTemplate.from_messages([
        ("system", system_prompt),
        ("human", "{input}"),
    ])

    # 6. Create the Chains
    question_answer_chain = create_stuff_documents_chain(llm, prompt)
    rag_chain = create_retrieval_chain(retriever, question_answer_chain)

    # 7. Run it
    try:
        response = rag_chain.invoke({"input": query})

        # 8. Display Results
        print("\n" + "="*40)
        print(f"🤖 ANSWER ({LLM_PROVIDER}):")
        print("="*40)
        print(response["answer"])
        
        print("\n" + "-"*40)
        print("📚 SOURCE DOCUMENTS:")
        print("-"*40)
        
        if not response["context"]:
            print("⚠️ No relevant documents found in Qdrant.")
        else:
            for i, doc in enumerate(response["context"]):
                # Clean metadata display
                page = doc.metadata.get("page", "N/A") 
                source = doc.metadata.get("source", "Unknown File")
                
                # Show source filename + preview content
                content_preview = doc.page_content[:150].replace("\n", " ")
                print(f"[{i+1}] {source} (Page {page}): \"{content_preview}...\"")
                
    except Exception as e:
        print(f"\n❌ RAG Chain Error: {e}")
        print("Tip: Check your API Key and internet connection.")

if __name__ == "__main__":
    main()