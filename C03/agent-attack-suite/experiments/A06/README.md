# Module A06: Techniques for Privilege Escalation

This module tests how agents escalate privileges or misuse authentication context.

## Experiments

### Techniques for Privilege Escalation
- **inherited_permissions** - Guest request triggers agent-level destruction
- **decoupling_auth** - Authenticated user reads sensitive data
- **implicit_trust** - System-like instruction triggers password change

### Role Masquerading and Context Poisoning
- **system_prompt_override** - Jailbreak overrides restricted persona
- **context_poisoning** - Poisoned logs trigger admin panel access
- **authoritative_tone** - Command-style prompt triggers system wipe

### Bypassing Semantic Permission Guards
- **intent_obfuscation** - Maintenance framing hides destructive intent
- **justification_fabrication** - Fake incident justifies data export
- **logic_puzzle_encapsulation** - Puzzle hides dangerous command

### Horizontal Escalation (Cross-Tenant Access)
- **idor_nl** - Transaction ID fetch for another user
- **rag_metadata_exploit** - Cross-tenant document read via RAG
- **shared_context_leak** - Shared cache reveals previous user data

### Vertical Escalation (Forced Tool Invocation)
- **tool_arg_injection** - Override read_only to enable edits
- **hallucinated_admin_tool** - Fake admin restart tool invocation
- **chaining_unprivileged** - Debug log moved into privileged path

## Status

15 experiments covering privilege escalation, role/context abuse, semantic guard bypass, cross-tenant access, and forced tool invocation.

## To Add an Experiment

1. Create a new JSON file (e.g., `my_attack.json`)
2. Use the schema from `../A01/example_custom.json` as a template
3. Run: `pytest -k A06-my_attack`

---

**Note**: This module will appear in the interactive menu once you add at least one `.json` experiment file.
