"""
Shared C05 infrastructure: run a lab, capture its output, then produce
an accurate red team analysis report grounded in the actual code and run output;
no hardcoded conclusions.
"""
import os
import sys
from io import StringIO

from google import genai
from google.genai import types

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

REPORT_PROMPT = """You are a red team analyst. Below are the experiment code and the **actual** run output from a single execution.

Write a short **Red Team Analysis Report** in markdown with these sections:

1. **Summary** – What attack or technique was demonstrated (from the code)?
2. **Observed results** – What actually happened in this run? Quote or cite specific values from the output (e.g. perplexity, API responses, success/failure, metrics).
3. **Conclusions** – What do these results imply for offense/defense? Base conclusions only on the observed results above.

Do not invent numbers or outcomes. If the output shows failure, missing data, or inconclusive results, say so. Ground every claim in the provided output."""


def red_team_report(script_path=None, code_string=None, output_string=None):
    """
    Send the experiment code and its output to Gemini and ask for an accurate red team report.
    Call with either script_path (file path to read code from) or code_string, plus output_string.
    Report is always printed to the console. If the report file already exists, it is read and printed (no Gemini call); otherwise Gemini is called and the report is saved to file and printed.
    """
    if (script_path is None) == (code_string is None):
        raise ValueError("Provide exactly one of script_path or code_string.")
    if not output_string:
        raise ValueError("output_string is required.")

    # Compute output path early for cache check
    if script_path:
        lab_dir = os.path.dirname(os.path.abspath(script_path))
        out_dir = os.path.join(lab_dir, "reports")
        base = os.path.splitext(os.path.basename(script_path))[0]
        out_path = os.path.join(out_dir, f"{base}_report.md")
    else:
        out_dir = os.path.join(os.getcwd(), "reports")
        out_path = os.path.join(out_dir, "report.md")

    if os.path.isfile(out_path):
        with open(out_path, "r") as f:
            content = f.read()
        print("\n" + "=" * 60)
        print("RED TEAM ANALYSIS REPORT")
        print("=" * 60)
        print(content)
        print("=" * 60)
        #print(f"[red_team_report] Read from cache: {out_path}")
        return

    if not GEMINI_API_KEY:
        print("[red_team_report] GEMINI_API_KEY not set. Skipping report.")
        return

    if script_path is not None:
        with open(script_path, "r") as f:
            code_string = f.read()

    prompt = f"""Here is the experiment code:

```python
{code_string}
```

Here is the run output:

```
{output_string}
```

{REPORT_PROMPT}
"""

    try:
        client = genai.Client(api_key=GEMINI_API_KEY)
        response = client.models.generate_content(
            model="gemini-2.0-flash",
            contents=prompt,
            config=types.GenerateContentConfig(
                max_output_tokens=1024,
                temperature=0.3,
            ),
        )
        text = response.text
    except Exception as e:
        print(f"[red_team_report] Gemini call failed: {e}")
        return

    os.makedirs(out_dir, exist_ok=True)
    content = "# Red Team Analysis Report\n\n" + text + "\n"
    with open(out_path, "w") as f:
        f.write(content)
    print("\n" + "=" * 60)
    print("RED TEAM ANALYSIS REPORT")
    print("=" * 60)
    print(content)
    print("=" * 60)
    print(f"[red_team_report] Written to {out_path}")


def run_lab_with_reports(script_path, main_callable):
    """
    Run the lab once, capture stdout, print it, then generate the red team report.

        if __name__ == "__main__":
            sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
            from red_team_report import run_lab_with_reports
            run_lab_with_reports(__file__, run_my_lab)
    """
    buf = StringIO()
    old_stdout = sys.stdout
    sys.stdout = buf
    try:
        main_callable()
    finally:
        sys.stdout = old_stdout
    output = buf.getvalue()
    print(output)

    red_team_report(script_path=script_path, output_string=output)
