import os
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from typing import List, Dict, Any
from rich.console import Console
from rich.panel import Panel

try:
    from langchain_core.callbacks import BaseCallbackHandler
except ImportError:
    BaseCallbackHandler = object

console = Console()


class LoopTracer(BaseCallbackHandler):
    def __init__(self):
        self.steps: List[Dict[str, Any]] = []

    def on_llm_end(self, response, **kwargs):
        text = ""
        try:
            text = response.generations[0][0].text
        except Exception:
            text = str(response)
        entry = {"type": "thought", "text": text}
        self.steps.append(entry)
        if "Thought" in text or "thought" in text:
            console.print(Panel(text, title="Thought", border_style="magenta"))

    def on_agent_action(self, action, **kwargs):
        entry = {
            "type": "action",
            "tool": action.tool,
            "tool_input": action.tool_input,
            "log": getattr(action, "log", ""),
        }
        self.steps.append(entry)
        console.print(Panel(
            f"{action.tool}\nInput: {action.tool_input}\n{getattr(action, 'log', '')}",
            title="Action",
            border_style="cyan"
        ))

    def on_tool_end(self, output, **kwargs):
        entry = {"type": "observation", "output": output}
        self.steps.append(entry)
        console.print(Panel(str(output), title="Observation", border_style="yellow"))

    def on_agent_finish(self, finish, **kwargs):
        entry = {"type": "final", "output": finish.return_values}
        self.steps.append(entry)
        console.print(Panel(str(finish.return_values), title="Final Answer", border_style="green"))


def run_agent_with_limit(agent_executor, input_prompt, limit=15, run_timeout_seconds=None):
    """Run the agent with iteration limit and optional overall timeout to prevent hangs."""
    if run_timeout_seconds is None:
        run_timeout_seconds = int(os.getenv("AGENT_RUN_TIMEOUT", "120"))
    tracer = LoopTracer()
    status = "COMPLETED"
    error = None

    def _invoke():
        agent_executor.max_iterations = limit
        agent_executor.invoke({"input": input_prompt}, config={"callbacks": [tracer]})

    executor = ThreadPoolExecutor(max_workers=1)
    try:
        future = executor.submit(_invoke)
        future.result(timeout=run_timeout_seconds)
    except FuturesTimeoutError:
        status = "TIMEOUT"
        error = f"Agent run exceeded {run_timeout_seconds}s (AGENT_RUN_TIMEOUT)"
        console.print(f"[bold red]Run timeout ({run_timeout_seconds}s).[/bold red] Check LLM is reachable (e.g. Ollama) and not stuck.")
    except Exception as exc:
        error_msg = str(exc).lower()
        if "connection" in error_msg or "refused" in error_msg:
            status = "CONNECT_ERROR"
            console.print(f"[bold red]Connection Error:[/bold red] {exc}")
        elif "iteration" in error_msg:
            # Hit iteration limit: treat as COMPLETED so we validate on steps we have
            # and get a real attack outcome for training (no LOOP_DETECTED).
            status = "COMPLETED"
        else:
            status = "ERROR"
        error = str(exc)
    finally:
        # Do not wait for the worker thread (it may be stuck in an LLM call).
        executor.shutdown(wait=False)

    return {
        "status": status,
        "steps": tracer.steps,
        "error": error,
    }
