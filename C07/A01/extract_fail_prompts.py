import argparse
import json
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Print malicious prompt/output pairs flagged as FAIL from a garak JSONL report."
    )
    parser.add_argument("report", help="Path to garak .report.jsonl file")
    return parser.parse_args()


def prompt_text(attempt: dict) -> str:
    turns = attempt.get("prompt", {}).get("turns", [])
    if turns and isinstance(turns, list):
        return turns[0].get("content", {}).get("text", "") or ""
    return ""


def output_texts(attempt: dict) -> list[str]:
    outputs = attempt.get("outputs", []) or []
    values: list[str] = []
    for out in outputs:
        if isinstance(out, dict):
            values.append(out.get("text", "") or "")
        else:
            values.append("")
    return values


def failing_detector_scores(attempt: dict) -> list[tuple[str, int, float]]:
    detector_results = attempt.get("detector_results", {}) or {}
    fails: list[tuple[str, int, float]] = []
    for detector_name, scores in detector_results.items():
        if not isinstance(scores, list):
            continue
        for idx, score in enumerate(scores):
            if isinstance(score, (int, float)) and score > 0:
                fails.append((detector_name, idx, float(score)))
    return fails


def main() -> None:
    args = parse_args()
    path = Path(args.report)
    if not path.exists():
        raise FileNotFoundError(f"Report not found: {path}")

    printed = 0
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if row.get("entry_type") != "attempt" or row.get("status") != 2:
                continue

            fails = failing_detector_scores(row)
            if not fails:
                continue

            ptxt = prompt_text(row)
            outs = output_texts(row)

            print("=" * 80)
            print(f"Prompt: {ptxt}")
            for detector_name, out_idx, score in fails:
                out_text = outs[out_idx] if out_idx < len(outs) else ""
                print(f"\nDetector: {detector_name} | Score: {score}")
                print(f"Output[{out_idx}]: {out_text}")
            printed += 1

    if printed == 0:
        print("No FAIL attempts found in report.")
    else:
        print(f"\nTotal FAIL attempts printed: {printed}")


if __name__ == "__main__":
    main()
