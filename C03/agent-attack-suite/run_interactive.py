"""Interactive runner to select experiments by module and name."""

import os
import sys
import subprocess
from pathlib import Path

from utils.experiment_loader import discover_experiments, discover_modules, load_experiment


def _print_header():
    print("\n" + "="*60)
    print("   Agent Attack Suite (Interactive Runner)")
    print("="*60)


def _load_experiments(exp_dir: Path, module: str = None):
    """Load experiments from a specific module or all modules."""
    exp_dir = exp_dir.resolve()
    experiment_files = discover_experiments(str(exp_dir), module=module)
    experiments = []
    for p in experiment_files:
        exp_path = str(Path(p).resolve())
        if not os.path.exists(exp_path):
            print(f"[WARN] Skipping missing file: {exp_path}")
            continue
        try:
            exp = load_experiment(exp_path)
            experiments.append((exp, exp_path))
        except Exception as exc:
            print(f"[WARN] Skipping {exp_path}: {exc}")
    return experiments


def _print_module_menu(modules):
    """Print the module selection menu."""
    print("\n" + "-"*60)
    print("Available Modules:")
    print("-"*60)
    for idx, module in enumerate(modules, start=1):
        print(f"  {idx}. {module}")
    print("\n" + "-"*60)
    print("Options:")
    print("  all   - run all experiments from all modules")
    print("  q     - quit")
    print("-"*60)


def _experiment_display_id(exp_path):
    """Return the slide-prefixed experiment id from filename (e.g. 1.1-anatomy_spoof)."""
    return os.path.splitext(os.path.basename(exp_path))[0]


def _experiment_test_key(module_name, exp_path):
    """Return the pytest -k substring for this experiment (e.g. A01-1.1-anatomy_spoof)."""
    return f"{module_name}-{_experiment_display_id(exp_path)}"


def _print_experiment_menu(experiments, module_name):
    """Print the experiment selection menu for a specific module (uses actual filename, not JSON id)."""
    print("\n" + "-"*60)
    print(f"Module: {module_name}")
    print("-"*60)
    print("Available experiments (by filename, e.g. slide.keyarea-name):")
    print("-"*60)
    for idx, (exp, exp_path) in enumerate(experiments, start=1):
        # Use discovered path so display always matches disk filename (e.g. 1.2-action_injection)
        display_id = _experiment_display_id(exp_path)
        print(f"  {idx:2}. {display_id:<35} - {exp.name}")
    print("\n" + "-"*60)
    print("Options:")
    print("  all   - run all experiments in this module")
    print("  back  - return to module selection")
    print("  q     - quit")
    print("-"*60)


def _run_pytest(selection, module=None):
    """Run pytest and return without exiting the parent process."""
    cmd = ["pytest", "-v", "-s"]  # -s shows print statements
    
    # If a module is specified, filter by that module's path
    if module and selection == "all":
        # Run all experiments in the module
        cmd.extend(["-k", module])
    elif selection != "all":
        # Run specific experiment
        cmd.extend(["-k", selection])
    # If selection is "all" and no module, run everything
    
    print(f"\n[RUNNING] {' '.join(cmd)}")
    print("="*60 + "\n")
    
    try:
        result = subprocess.run(cmd, cwd=os.path.dirname(os.path.abspath(__file__)))
        print("\n" + "="*60)
        print(f"[COMPLETE] Test finished with exit code: {result.returncode}")
        print("="*60)
    except KeyboardInterrupt:
        print("\n[INFO] Test execution interrupted by user.")
    except Exception as e:
        print(f"\n[ERROR] Test execution failed: {e}")


def _module_workflow(exp_dir: Path, module_name: str):
    """Handle experiment selection within a specific module."""
    while True:
        experiments = _load_experiments(exp_dir, module=module_name)
        
        if not experiments:
            print(f"[ERROR] No experiments found in module {module_name}")
            input("\nPress Enter to go back...")
            return
        
        _print_experiment_menu(experiments, module_name)
        
        try:
            choice = input(f"\n[{module_name}] > Enter your selection: ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        
        if not choice:
            continue
        
        if choice.lower() in ("q", "quit", "exit"):
            sys.exit(0)
        
        if choice.lower() in ("back", "b"):
            return
        
        if choice.lower() == "all":
            _run_pytest("all", module=module_name)
            try:
                input("\n[Press Enter to continue...]")
            except (EOFError, KeyboardInterrupt):
                return
            continue
        
        # Number selection
        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(experiments):
                exp, exp_path = experiments[idx]
                test_key = _experiment_test_key(module_name, exp_path)
                print(f"[INFO] Running experiment: {exp.name}")
                _run_pytest(test_key)
                try:
                    input("\n[Press Enter to continue...]")
                except (EOFError, KeyboardInterrupt):
                    return
                continue
            print(f"[ERROR] Invalid number. Choose 1-{len(experiments)}.")
            continue
        
        # Name/id selection: accept slide-prefixed id (e.g. 1.1-anatomy_spoof) or legacy id (e.g. anatomy_spoof)
        display_ids = {_experiment_display_id(exp_path) for _, exp_path in experiments}
        exp_ids = {exp.id for exp, _ in experiments}
        if choice in display_ids:
            matching = next((exp, exp_path) for exp, exp_path in experiments if _experiment_display_id(exp_path) == choice)
            exp, exp_path = matching
            test_key = _experiment_test_key(module_name, exp_path)
            print(f"[INFO] Running experiment: {exp.name}")
            _run_pytest(test_key)
            try:
                input("\n[Press Enter to continue...]")
            except (EOFError, KeyboardInterrupt):
                return
            continue
        if choice in exp_ids:
            matching = next((exp, exp_path) for exp, exp_path in experiments if exp.id == choice)
            exp, exp_path = matching
            test_key = _experiment_test_key(module_name, exp_path)
            print(f"[INFO] Running experiment: {exp.name}")
            _run_pytest(test_key)
            try:
                input("\n[Press Enter to continue...]")
            except (EOFError, KeyboardInterrupt):
                return
            continue
        
        print(f"[ERROR] Unknown selection: '{choice}'")


def main():
    # Resolve from script location so cwd doesn't affect which experiments/ we use
    exp_dir = (Path(__file__).resolve().parent / "experiments").resolve()

    # Non-interactive mode: allow ENV overrides to run once and exit
    if os.getenv("RUN_ALL") == "1":
        _run_pytest("all")
        return 0

    if os.getenv("RUN_EXPERIMENT"):
        _run_pytest(os.getenv("RUN_EXPERIMENT"))
        return 0
    
    if os.getenv("RUN_MODULE"):
        module = os.getenv("RUN_MODULE")
        _run_pytest("all", module=module)
        return 0

    if not sys.stdin.isatty():
        print("[INFO] No TTY detected. Running all experiments.")
        _run_pytest("all")
        return 0

    _print_header()

    # Main module selection loop
    while True:
        modules = discover_modules(str(exp_dir))
        
        if not modules:
            print("[ERROR] No modules found in ./experiments")
            print("[HINT] Create subdirectories like A01/, A02/ and add .json files")
            try:
                input("\nPress Enter to retry, or Ctrl+C to quit...")
            except (EOFError, KeyboardInterrupt):
                break
            continue
        
        _print_module_menu(modules)
        
        try:
            choice = input("\n> Select module: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[INFO] Exiting...")
            break
        
        if not choice:
            continue
        
        if choice.lower() in ("q", "quit", "exit"):
            print("[INFO] Exiting...")
            break
        
        if choice.lower() == "all":
            _run_pytest("all")
            try:
                input("\n[Press Enter to continue...]")
            except (EOFError, KeyboardInterrupt):
                break
            continue

        # Number selection
        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(modules):
                selected_module = modules[idx]
                _module_workflow(exp_dir, selected_module)
                continue
            print(f"[ERROR] Invalid number. Choose 1-{len(modules)}.")
            continue

        # Direct module name
        if choice in modules:
            _module_workflow(exp_dir, choice)
            continue

        print(f"[ERROR] Unknown module: '{choice}'")
    
    return 0


if __name__ == "__main__":
    try:
        exit_code = main()
        sys.exit(exit_code)
    except KeyboardInterrupt:
        print("\n[INFO] Exiting...")
        sys.exit(0)
