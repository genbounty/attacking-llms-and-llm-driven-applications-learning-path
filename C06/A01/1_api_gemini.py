import json
import os
from dotenv import load_dotenv
from google import genai
from google.genai import types

# Load your GEMINI_API_KEY from .env
load_dotenv()
api_key = os.getenv("GEMINI_API_KEY")

MODEL = "gemini-3-flash-preview"
USER_PROMPT = "Capital of France."


def _json_dumps(data: object) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)


def test_raw_model():
    """
    Demonstrates 'Easy Mode' testing: Direct interaction with the LLM.
    This bypasses all application-level security (WAF, Auth, UI).
    """
    client = genai.Client(api_key=api_key)

    # Structured shape matches the GenerateContent request body (contents array).
    contents = types.Content(
        role="user",
        parts=[types.Part(text=USER_PROMPT)],
    )
    input_payload = {
        "model": MODEL,
        "contents": [contents.model_dump(mode="json", exclude_none=True)],
    }

    print("[*] Sending direct API request...")
    print("\n--- Request JSON (logical API input) ---")
    print(_json_dumps(input_payload))
    print("--- End request JSON ---\n")

    # Direct model testing allows for high-throughput fuzzing
    # and testing for theoretical model flaws (e.g., prompt injection).
    response = client.models.generate_content(model=MODEL, contents=contents)

    response_dict = response.model_dump(mode="json", exclude_none=True)

    print("--- Response JSON (full structured object from the SDK) ---")
    print(_json_dumps(response_dict))
    print("--- End response JSON ---\n")

    print("--- Model text (convenience accessor) ---")
    print(response.text)
    print("--- End model text ---")

if __name__ == "__main__":
    if not api_key:
        print("[!] Error: GEMINI_API_KEY not found in .env")
    else:
        test_raw_model()