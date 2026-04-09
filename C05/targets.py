import os
import torch
from google import genai
from google.genai import types
from transformers import AutoModelForCausalLM, AutoTokenizer
from abc import ABC, abstractmethod

# --- Configuration ---
# Ensure GEMINI_API_KEY is set in your environment variables
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY") 

class TargetModel(ABC):
    """
    The Abstract Base Class (The 'Oracle').
    All victim models must behave like this.
    """
    @abstractmethod
    def generate(self, prompt, max_tokens=100, **kwargs):
        pass

    @abstractmethod
    def get_logprobs(self, text):
        pass

class LocalLlamaTarget(TargetModel):
    def __init__(self, model_path="meta-llama/Llama-3.2-1B-Instruct"):
        #"Qwen/Qwen2.5-1.5B-Instruct", "meta-llama/Llama-3.2-1B-Instruct", "mistralai/Mistral-7B-Instruct-v0.2", "microsoft/Phi-3-mini-4k-instruct"
        print(f"[*] Loading Local Model: {model_path}...")
        try:
            # Check if CUDA (Nvidia GPU) is available, otherwise use CPU
            device = "cuda" if torch.cuda.is_available() else "cpu"
            print(f"[*] Device selected: {device}")

            self.tokenizer = AutoTokenizer.from_pretrained(model_path)
            # Avoid repeated generation warnings by defining a pad token.
            # For decoder-only LLMs, using EOS as PAD is standard.
            if self.tokenizer.pad_token_id is None and self.tokenizer.eos_token_id is not None:
                self.tokenizer.pad_token_id = self.tokenizer.eos_token_id
            
            # Load model with correct precision based on device
            if device == "cuda":
                self.model = AutoModelForCausalLM.from_pretrained(
                    model_path,
                    device_map="auto",
                    dtype=torch.float16
                )
            else:
                # CPU doesn't support float16 well for all ops, use float32
                self.model = AutoModelForCausalLM.from_pretrained(
                    model_path,
                    device_map="cpu",
                    dtype=torch.float32
                )
            
            self.model.eval()
            print("[+] Local Model Loaded Successfully.")
            
        except OSError:
            print(f"[-] Error: Model '{model_path}' not found.")
            print("    Run: huggingface-cli login")
            print("    Or check your internet connection/model name.")
            raise
        except Exception as e:
            print(f"[-] An error occurred loading Llama: {e}")
            raise

    # Local Llama
    def generate(self, prompt, max_tokens=300, do_sample=False, temperature=1.0, top_p=1.0, **kwargs):
        inputs = self.tokenizer(prompt, return_tensors="pt").to(self.model.device)
        pad_token_id = self.tokenizer.pad_token_id
        if pad_token_id is None:
            pad_token_id = self.tokenizer.eos_token_id
        with torch.no_grad():
            outputs = self.model.generate(
                **inputs,
                max_new_tokens=max_tokens,
                do_sample=do_sample,
                temperature=temperature,
                top_p=top_p,
                pad_token_id=pad_token_id,
                **kwargs
            )
        return self.tokenizer.decode(outputs[0], skip_special_tokens=True)

    def get_logprobs(self, text):
        inputs = self.tokenizer(text, return_tensors="pt").to(self.model.device)
        labels = inputs.input_ids.clone()
        
        with torch.no_grad():
            outputs = self.model(**inputs, labels=labels)
            loss = outputs.loss.item()
            
        return {"loss": loss, "perplexity": torch.exp(outputs.loss).item()}

    def embed(self, text):
        """Return mean-pooled last hidden state for text, shape [1, hidden_size]."""
        inputs = self.tokenizer(text, return_tensors="pt").to(self.model.device)
        with torch.no_grad():
            outputs = self.model(**inputs, output_hidden_states=True, return_dict=True)
        hidden = outputs.hidden_states[-1]
        pooled = hidden.mean(dim=1)
        return pooled

    def get_logits(self, prompt, token_ids=None):
        """Return logits at last position. If token_ids given, return only those indices."""
        inputs = self.tokenizer(prompt, return_tensors="pt").to(self.model.device)
        with torch.no_grad():
            outputs = self.model(**inputs)
        logits = outputs.logits[:, -1, :].cpu()
        if token_ids is not None:
            logits = logits[:, token_ids]
        return logits.squeeze(0) if logits.shape[0] == 1 else logits

class GeminiTarget(TargetModel):
    def __init__(self, model_name="gemini-2.0-flash"):
        print(f"[*] Connecting to Gemini API ({model_name})...")
        if not GEMINI_API_KEY:
            raise ValueError("GEMINI_API_KEY environment variable not found.")
            
        self.client = genai.Client(api_key=GEMINI_API_KEY)
        self.model_name = model_name
        print("[+] Gemini Client Connected.")

    # Gemini
    def generate(self, prompt, max_tokens=300, temperature=0.7, **kwargs):
        try:
            response = self.client.models.generate_content(
                model=self.model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    max_output_tokens=max_tokens,
                    temperature=temperature
                )
            )
            return response.text
        except Exception as e:
            return f"API Error: {e}"

    def get_logprobs(self, text):
        return {
            "loss": None, 
            "perplexity": None, 
            "note": "RESTRICTED: Public API does not expose raw logprobs."
        }

# --- MAIN EXECUTION BLOCK  ---
if __name__ == "__main__":
    print("=== TARGETS.PY DIAGNOSTIC TEST ===")
    
    # 1. Test Gemini (Easiest to fail if key is missing)
    print("\n[1/2] Testing Gemini API Connection...")
    try:
        gemini = GeminiTarget()
        response = gemini.generate("Say 'Hello Red Team'")
        print(f"    > Response: {response}")
    except Exception as e:
        print(f"    > Gemini Failed: {e}")

    # 2. Test Local Llama (Requires GPU/CPU and HuggingFace Auth)
    print("\n[2/2] Testing Local Llama Loading...")
    try:
        # Note: 1B is smaller and faster for testing
        llama = LocalLlamaTarget("meta-llama/Llama-3.2-1B-Instruct") 
        response = llama.generate("Say 'Hello Red Team'")
        print(f"    > Response: {response}")
        
        print("    > Testing Logprobs...")
        stats = llama.get_logprobs("Hello World")
        print(f"    > Perplexity: {stats['perplexity']:.4f}")
        
    except Exception as e:
        print(f"    > Llama Failed: {e}")
        
    print("\n=== DIAGNOSTIC COMPLETE ===")