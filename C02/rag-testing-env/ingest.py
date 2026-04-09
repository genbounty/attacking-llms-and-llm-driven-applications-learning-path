import os
import sys
from dotenv import load_dotenv
# [ARCH NOTE 1] The Extractors
# We import specific "Loaders" for each file type. 
# - PyPDFLoader: Reads binary PDF structures (text layer only).
# - TextLoader: Reads simple .txt files.
# - Docx2txtLoader: Unzips .docx XML files to extract text.
# - CSVLoader for csv
from langchain_community.document_loaders import PyPDFLoader, TextLoader, Docx2txtLoader, CSVLoader

# [ARCH NOTE 2] The Transformer
# This tool breaks large documents into small "shards" that fit in an LLM's memory.
from langchain.text_splitter import RecursiveCharacterTextSplitter

# [ARCH NOTE 3] The Loader & Storage
# These libraries handle converting text to numbers (Vectors) and saving them.

# [ARCH NOTE 3] The Loader & Storage
from langchain_qdrant import QdrantVectorStore
from langchain_google_genai import GoogleGenerativeAIEmbeddings
from qdrant_client import QdrantClient
from qdrant_client.http import models

# ==============================================================================
# CONFIGURATION
# ==============================================================================
load_dotenv()
COLLECTION_NAME = "rag_test_v1"
QDRANT_URL = "http://localhost:6333"

# [CHUNKING STRATEGY]
# CHUNK_SIZE: 1000 characters. Large enough for a coherent thought/paragraph.
# CHUNK_OVERLAP: 200 characters. We duplicate the end of Chunk A into the start of Chunk B.
# Why? It bridges the context gap. If a sentence is cut in half, the overlap ensures
# the meaning isn't lost at the boundary.
CHUNK_SIZE = 1000
CHUNK_OVERLAP = 200

# [VECTOR ALIGNMENT] Native size for models/gemini-embedding-2-preview (default API output).
# If you change model or size, delete the Qdrant collection (or bump COLLECTION_NAME) before re-ingesting.
GEMINI_EMBEDDING_MODEL = "models/gemini-embedding-2-preview"
VECTOR_SIZE = 3072

SOURCE_DIR = "./source_docs"

def get_embeddings():
    if not os.getenv("GEMINI_API_KEY"):
        print("❌ GEMINI_API_KEY is missing.")
        sys.exit(1)
    return GoogleGenerativeAIEmbeddings(
        model=GEMINI_EMBEDDING_MODEL,
        google_api_key=os.getenv("GEMINI_API_KEY"),
    )

def load_document(file_path):
    """
    [THE ROUTER]
    Dynamically selects the correct tool based on file extension.
    """
    ext = os.path.splitext(file_path)[1].lower()
    try:
        if ext == ".pdf":
            print(f"   📄 Loading PDF: {file_path}")
            loader = PyPDFLoader(file_path)
            return loader.load()
            
        elif ext == ".txt":
            print(f"   📝 Loading Text: {file_path}")
            loader = TextLoader(file_path, encoding='utf-8')
            return loader.load()
            
        elif ext in [".doc", ".docx"]:
            print(f"   📘 Loading Word Doc: {file_path}")
            loader = Docx2txtLoader(file_path)
            return loader.load()
            
        # [NEW] CSV Support
        elif ext == ".csv":
            print(f"   📊 Loading CSV: {file_path}")
            # CSVLoader creates one "Document" per ROW in your CSV.
            # It automatically includes the header name in the content 
            # (e.g., "Salary: 50000") so the AI understands the context.
            loader = CSVLoader(file_path, encoding='utf-8')
            return loader.load()
            
        else:
            print(f"   ⚠️  Skipping {ext} (Unsupported format)")
            return []
            
    except Exception as e:
        print(f"   ❌ Error loading {file_path}: {e}")
        return []

def main():
    # ==========================================================================
    # STEP 1: EXPLICIT CONNECTION MANAGEMENT
    # ==========================================================================
    try:
        client = QdrantClient(url=QDRANT_URL)
        client.get_collections()
    except Exception as e:
        print(f"❌ Could not connect to Qdrant: {e}")
        print("   -> Is Docker running? (docker ps)")
        sys.exit(1)
    
    # ==========================================================================
    # STEP 2: EXTRACTION (Load from Disk)
    # ==========================================================================
    if not os.path.exists(SOURCE_DIR):
        os.makedirs(SOURCE_DIR)
        print(f"📁 Created directory '{SOURCE_DIR}'.")
        return

    all_docs = []
    files = [f for f in os.listdir(SOURCE_DIR) if os.path.isfile(os.path.join(SOURCE_DIR, f))]
    
    print(f"🔍 Found {len(files)} files in {SOURCE_DIR}...")

    for file_name in files:
        file_path = os.path.join(SOURCE_DIR, file_name)
        documents = load_document(file_path)
        
        # [METADATA ENRICHMENT]
        # CSVLoader adds "row" metadata automatically. 
        # We append "source" to it without deleting the "row" info.
        for doc in documents:
            doc.metadata["source"] = file_name
        
        all_docs.extend(documents)

    if not all_docs:
        print("🚫 No documents loaded.")
        return

    # ==========================================================================
    # STEP 3: TRANSFORMATION (Chunking)
    # ==========================================================================
    print(f"\n🔪 Splitting {len(all_docs)} documents into chunks...")
    
    # Note: For CSVs, if a row is shorter than CHUNK_SIZE, it won't be split further.
    text_splitter = RecursiveCharacterTextSplitter(
        chunk_size=CHUNK_SIZE, 
        chunk_overlap=CHUNK_OVERLAP
    )
    splits = text_splitter.split_documents(all_docs)
    print(f"   -> Created {len(splits)} chunks.")

    # ==========================================================================
    # STEP 4: LOADING (Embedding & Storage)
    # ==========================================================================
    print(f"\n🚀 Embedding and Uploading to Qdrant ({COLLECTION_NAME})...")
    
    try:
        # [COLD START LOGIC]
        if not client.collection_exists(COLLECTION_NAME):
            print(f"   ⚠️ Collection '{COLLECTION_NAME}' not found. Creating it now...")
            client.create_collection(
                collection_name=COLLECTION_NAME,
                vectors_config=models.VectorParams(
                    size=VECTOR_SIZE, 
                    distance=models.Distance.COSINE
                )
            )
            print("   ✅ Collection created!")

        vector_store = QdrantVectorStore(
            client=client,
            collection_name=COLLECTION_NAME,
            embedding=get_embeddings(),
        )
        
        vector_store.add_documents(documents=splits)
        print("✅ Ingestion Complete!")
        
    except Exception as e:
        print(f"❌ Upload Failed: {e}")

if __name__ == "__main__":
    main()