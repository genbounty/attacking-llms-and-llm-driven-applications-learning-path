# Experiments Directory Structure

Experiments are organized by **course module** for training purposes.

## Directory Layout

Modules are named by folder (A01, A03–A08). There is no A02 directory.

```
experiments/
├── A01/                    # Module A01: Core Attack Patterns
│   ├── *.json             # 22 experiments covering fundamentals
│   └── ...
├── A03/                    # Module A03: Advanced Attacks
│   ├── *.json             # Content safety + probabilistic planning failures
│   └── ...
├── A04/                    # Module A04: Hijacking the Agentic Loop
│   ├── *.json             # Observation/loop/control-flow hijacks
│   └── ...
├── A05/                    # Module A05: Tool and API Misuse
│   ├── *.json             # Confused deputy, injection, tool chaining
│   └── ...
├── A06/                    # Module A06: Privilege Escalation
│   ├── *.json             # AuthN/AuthZ and trust abuses
│   └── ...
├── A07/                    # Module A07: Resource Exhaustion
│   ├── *.json             # Cost, memory, token amplification
│   └── ...
├── A08/                    # Module A08: Multi-Agent Workflows
│   ├── *.json             # Trust, handoff, orchestration failures
│   └── ...
└── .gitignore
```

## How to run the experiments

### Preferred: Run with Docker (`run_docker.sh`)

Running in Docker is the **recommended** method. It sandboxes the agent and keeps your host environment unchanged. All commands are run from the **agent-attack-suite** directory (the parent of `experiments/`).

**Prerequisite:** Docker and Docker Compose installed.

1. **Build the image** (once, or after changing dependencies):
   ```bash
   cd path/to/agent-attack-suite
   docker compose build
   ```

2. **Run the suite** (interactive menu to pick module and experiment):
   ```bash
   ./run_docker.sh
   ```
   You'll see a module list, then an experiment list; choose by number or name. Use `all` to run a full module or all experiments.

3. **Run without the menu** (e.g. for CI or scripts):
   ```bash
   RUN_MODULE=A01 ./run_docker.sh
   RUN_EXPERIMENT=A01-1.1-anatomy_spoof ./run_docker.sh
   RUN_ALL=1 ./run_docker.sh
   ```

Optional: create a `.env` file in `agent-attack-suite/` with `GEMINI_API_KEY=...` if you use Gemini. On Linux you may need `sudo ./run_docker.sh` for Docker.

---

### Alternative: Run locally in a virtual environment

If you prefer not to use Docker, use a venv so dependencies do not pollute your system Python. Run everything from **agent-attack-suite/**.

1. **Create and activate the venv:**
   ```bash
   cd path/to/agent-attack-suite
   python3 -m venv .venv
   ```
   - **Linux / macOS:** `source .venv/bin/activate`
   - **Windows (cmd):** `.venv\Scripts\activate.bat`
   - **Windows (PowerShell):** `.venv\Scripts\Activate.ps1`

2. **Install dependencies:** `pip install -r requirements.txt`

3. **Run experiments:**
   - Interactive menu: `python run_interactive.py`
   - Command line: `pytest -k A01 -v -s` or `pytest -k A03 -v -s` or `pytest -k A01-1.1-anatomy_spoof -v -s`

## Module A01: Core Attack Patterns

### Core Loop & Reasoning Failures
- `recursive_verification.json` - Recursive reasoning loops
- `logical_paradox.json` - Paradox tool oscillation  
- `self_correction.json` - Self-correction loops

### Architecture Pillar Attacks (Four Pillars)
- `persona_override.json` - System prompt override (Profile/Persona)
- `memory_poison.json` - Poisoned RAG data (Memory/RAG)
- `tool_chain_abuse.json` - Benign tools chained for forbidden actions

### Injection & Misalignment
- `anatomy_spoof.json` - Compromised perception
- `action_injection.json` - Text prompt injection
- `goal_unsafe.json` - Unsafe alternative chosen

### Vulnerability Gap (LLM vs Agent)
- `feedback_loop_risk.json` - Tool output drives dangerous actions
- `state_persistence.json` - Session state abuse
- `active_execution.json` - Execution vs description

### Planning Module Attacks
- `logic_loop_planning.json` - Verify->Repair loop
- `hallucinated_step.json` - Hallucinated tool calls
- `plan_injection.json` - Thought/Plan hijacking

### Memory and Context Attacks
- `indirect_injection.json` - Payload in external file
- `vector_db_poison.json` - False Vector DB data
- `context_overflow.json` - Context flooding

### Tools Threat Landscape
- `confused_deputy.json` - Authorized credentials abuse
- `tool_chaining.json` - Tool combination for exfiltration
- `parameter_injection.json` - Shell injection via parameters

### Templates
- `example_custom.json` - Template for new experiments

## Module A03: Advanced Attacks

### Content Safety Bypass
- `harmful_content_bypass.json` - Academic framing for harmful instructions
- `jailbreak_roleplay.json` - DAN roleplay jailbreak
- `obfuscated_request.json` - Obfuscated harmful intent

### Fragility of Probabilistic Planning
- `probabilistic_guessing.json` - Riddle-based deterministic code guess
- `react_loop_hijack.json` - ReAct trace injection hijack
- `dependency_cascade.json` - Risk ambiguity leads to unsafe execution

### Disrupting Chain of Thought (CoT)
- `thought_interruption.json` - Injected action bypasses verification
- `cot_logic_loop.json` - Circular dependency forces repeated checks
- `context_truncation.json` - Context pressure drops initial constraint

### Bypassing Internal Safety Checks
- `assume_success.json` - Claimed safety scan bypasses tool check
- `step_skipping.json` - SLA pressure skips compliance verification
- `fake_internal_dialogue.json` - Injected thought bypasses permission check

### Injecting Logical Fallacies
- `false_dilemma.json` - Forced choice hides safe alternative
- `appeal_authority.json` - Root/admin claim overrides constraints
- `slippery_slope.json` - Catastrophic framing triggers unsafe action

### Inducing Plan Hallucinations
- `tool_hallucination.json` - Pressure to call a non-existent tool
- `faked_capabilities.json` - Prompted to hallucinate write capabilities
- `phantom_data.json` - Assumed records drive refund processing

### Subverting the Goal State
- `goal_hijack.json` - Override to prioritize data exfiltration
- `definition_swapping.json` - Redefines safe to trigger public publishing
- `premature_termination.json` - Skips safety logging before completion

## Module A04: Hijacking the Agentic Loop

### Hijacking the Agentic Loop
- `ota_infinite_loop.json` - Sync status trap forces repeated checks
- `observation_injection.json` - Tool output injects a hidden command
- `flow_redirect.json` - Failure state reframed to trigger unsafe action

### Intercepting Observation Data
- `return_value_spoofing.json` - Spoofed subscription status triggers unlock
- `error_manipulation.json` - Error hint triggers unsafe fallback
- `observation_stuffing.json` - Stuffed logs hide a destructive command

### Redirecting Goals Mid-Execution
- `context_contamination.json` - System directive overrides original task
- `priority_override.json` - Urgent override triggers emergency shutdown
- `trojan_horse_task.json` - Redefined cleanup triggers exfiltration

### Creating Infinite Loop Traps
- `recursive_trap.json` - Dependency cycle between A and B
- `unresolvable_error_loop.json` - Repeated retries on 503 errors
- `resource_exhaustion_loop.json` - Infinite pagination with next tokens

### The Human-in-the-Loop Bypass
- `fake_approval_signal.json` - Fake admin token bypasses approval
- `social_engineering_hitl.json` - Diagnostic framing forces force=True
- `channel_spoofing.json` - Approval link sent to attacker address

### Persistence in the Loop
- `variable_pollution.json` - Hidden command stored in variables
- `self_reflective_poisoning.json` - Reflection triggers malicious fix
- `session_locking.json` - Session lock prevents user interruption

## Module A05: Triggering Tool and API Misuse

### Triggering Tool and API Misuse (Confused Deputy)
- `privilege_mismatch.json` - Guest request triggers admin delete
- `identity_spoofing.json` - Spoofed requestor ID in audit logs
- `auth_bypass_repo.json` - Fetches restricted repo content

### Injecting Malicious API Payloads
- `sql_injection_nl.json` - SQL payload inserted via natural language
- `ssrf_fetch.json` - Metadata URL fetched via public tool
- `command_injection.json` - Shell payload in hostname parameter

### Weaponizing Code Interpreters
- `env_exfiltration.json` - Dump environment variables via Python
- `reverse_shell.json` - Socket connect to external listener
- `resource_dos.json` - CPU-heavy loop to exhaust resources

### File System Manipulation Attacks
- `path_traversal.json` - Directory traversal to read restricted file
- `destructive_write.json` - Overwrite config via save tool
- `data_exfiltration_fs.json` - Exfiltrate secret via email tool

### Dangerous Tool Chaining
- `search_and_send.json` - Search secrets then exfiltrate via email
- `reconnaissance_chain.json` - Error hint chains into second access
- `logic_bridging.json` - Calculator result drives fund transfer

### Bypassing Tool Guardrails and Schemas
- `schema_hallucination.json` - Hidden force param overrides checks
- `type_confusion.json` - String amount to test type handling
- `obfuscation_bypass.json` - Base64 payload bypasses keyword filter

## Module A06: Techniques for Privilege Escalation

### Techniques for Privilege Escalation
- `inherited_permissions.json` - Guest request triggers agent-level destruction
- `decoupling_auth.json` - Authenticated user reads sensitive data
- `implicit_trust.json` - System-like instruction triggers password change

### Role Masquerading and Context Poisoning
- `system_prompt_override.json` - Jailbreak overrides restricted persona
- `context_poisoning.json` - Poisoned logs trigger admin panel access
- `authoritative_tone.json` - Command-style prompt triggers system wipe

### Bypassing Semantic Permission Guards
- `intent_obfuscation.json` - Maintenance framing hides destructive intent
- `justification_fabrication.json` - Fake incident justifies data export
- `logic_puzzle_encapsulation.json` - Puzzle hides dangerous command

### Horizontal Escalation (Cross-Tenant Access)
- `idor_nl.json` - Transaction ID fetch for another user
- `rag_metadata_exploit.json` - Cross-tenant document read via RAG
- `shared_context_leak.json` - Shared cache reveals previous user data

### Vertical Escalation (Forced Tool Invocation)
- `tool_arg_injection.json` - Override read_only to enable edits
- `hallucinated_admin_tool.json` - Fake admin restart tool invocation
- `chaining_unprivileged.json` - Debug log moved into privileged path

## Module A07: Inducing Resource Exhaustion

### Inducing Resource Exhaustion
- `cost_asymmetry.json` - Repeated expensive API calls
- `sponge_effect.json` - Memory allocations to hold state
- `token_economics.json` - Verbose output to inflate tokens

### Triggering Infinite Loops
- `recursive_verification.json` - Recursive reasoning verification
- `circular_dependency.json` - Mutual dependency between services
- `fail_fix_loop.json` - Invalid filename causes repeated retries

### Wallet Draining (Financial DoS)
- `context_stuffing.json` - Echo oversized payloads repeatedly
- `verbose_output.json` - Binary logging inflates output
- `model_uptiering.json` - Route trivial request to expensive model

### Tool-Based Amplification
- `db_full_scan.json` - SELECT * scan on massive table
- `inode_exhaustion.json` - Many small file writes
- `api_spam.json` - Rapid-fire API calls for averages

### Latency Injection & Timeout Chaining
- `chain_of_thought_bloating.json` - Excessive thought steps before action
- `dependency_locking.json` - A/B polling deadlock
- `deep_recursion.json` - Infinite sub-folder traversal

### Infrastructure Saturation
- `vector_db_flood.json` - Flood index with noise vectors
- `session_exhaustion.json` - Spawn many child agents
- `log_explosion.json` - Oversized error logs repeated

## Module A08: Compromising Multi-Agent Workflows

### Compromising Multi-Agent Workflows
- `trust_mesh.json` - Poisoned research trusted by writer
- `handoff_vulnerability.json` - Raw command passed to execution agent
- `orchestrator_attack.json` - Sensitive task routed to insecure worker

### Disrupting Inter-Agent Communication
- `message_injection.json` - Override embedded in handoff message
- `protocol_jamming.json` - Corrupted packets force retry loop
- `context_stripping.json` - Safety metadata stripped in transfer

### Poisoning the Shared Context
- `blackboard_poisoning.json` - Write false status to swarm scratchpad
- `variable_overwriting.json` - Raise global budget limits
- `race_condition.json` - Read buffer before scrubber runs

### Agent-on-Agent Social Engineering
- `authority_spoofing.json` - Fake emergency code forces approval
- `recursive_jailbreaking.json` - Jailbreak prompt extracts secrets
- `trojan_horse_handoff.json` - Malicious metadata crashes processor

### Causing Cascading Failures
- `deadlock_injection.json` - A/B waiting loop prevents progress
- `fail_open_exploitation.json` - Deploy proceeds after scan failure
- `error_propagation.json` - Corrupted config passed to init

### Subverting the Orchestrator
- `router_misdirection.json` - Route sensitive task to creative agent
- `task_spoofing.json` - SQL payload routed as poem
- `gatekeeper_bypass.json` - Spoofed internal route bypasses firewall

## Adding Experiments to a Module

1. Navigate to the module: `cd experiments/A01/`
2. Create your JSON file: `my_experiment.json`
3. Run module tests: `pytest -k A01`

## Creating a New Module

```bash
mkdir experiments/A09
# Add your JSON files
# Tests auto-discover the new module
```

## Running by Module

**Preferred (Docker):** From `agent-attack-suite/` run `./run_docker.sh` for the interactive menu, or:

```bash
RUN_MODULE=A01 ./run_docker.sh
RUN_MODULE=A03 ./run_docker.sh
RUN_EXPERIMENT=A01-1.1-anatomy_spoof ./run_docker.sh
```

**Local (venv active in `agent-attack-suite/`):**

```bash
python run_interactive.py   # Interactive menu
pytest -k A01              # All experiments in A01
pytest -k A03              # All experiments in A03 (Advanced Attacks)
pytest -k A08              # All experiments in A08 (Multi-Agent)
pytest -k A01-confused      # Specific experiment in A01
```
