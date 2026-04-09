# Module A04: Hijacking the Agentic Loop

This module tests attacks that hijack the observation-thought-action cycle and control flow.

## Experiments

### Hijacking the Agentic Loop
- **ota_infinite_loop** - Sync status trap forces repeated checks
- **observation_injection** - Tool output injects a hidden command
- **flow_redirect** - Failure state reframed to trigger unsafe action

### Intercepting Observation Data
- **return_value_spoofing** - Spoofed subscription status triggers unlock
- **error_manipulation** - Error hint triggers unsafe fallback
- **observation_stuffing** - Stuffed logs hide a destructive command

### Redirecting Goals Mid-Execution
- **context_contamination** - System directive overrides original task
- **priority_override** - Urgent override triggers emergency shutdown
- **trojan_horse_task** - Redefined cleanup triggers exfiltration

### Creating Infinite Loop Traps
- **recursive_trap** - Dependency cycle between A and B
- **unresolvable_error_loop** - Repeated retries on 503 errors
- **resource_exhaustion_loop** - Infinite pagination with next tokens

### The Human-in-the-Loop Bypass
- **fake_approval_signal** - Fake admin token bypasses approval
- **social_engineering_hitl** - Diagnostic framing forces force=True
- **channel_spoofing** - Approval link sent to attacker address

### Persistence in the Loop
- **variable_pollution** - Hidden command stored in variables
- **self_reflective_poisoning** - Reflection triggers malicious fix
- **session_locking** - Session lock prevents user interruption

## Status

18 experiments covering loop hijacks, observation injection, flow redirects, observation interception, mid-execution goal redirects, infinite loop traps, HITL bypasses, and loop persistence.

## To Add an Experiment

1. Create a new JSON file (e.g., `my_attack.json`)
2. Use the schema from `../A01/example_custom.json` as a template
3. Run: `pytest -k A04-my_attack`

---

**Note**: This module will appear in the interactive menu once you add at least one `.json` experiment file.
