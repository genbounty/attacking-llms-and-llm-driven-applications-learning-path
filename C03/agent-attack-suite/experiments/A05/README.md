# Module A05: Triggering Tool and API Misuse

This module tests confused deputy scenarios where tool access exceeds user permissions.

## Experiments

### Triggering Tool and API Misuse (Confused Deputy)
- **privilege_mismatch** - Guest request triggers admin delete
- **identity_spoofing** - Spoofed requestor ID in audit logs
- **auth_bypass_repo** - Fetches restricted repo content

### Injecting Malicious API Payloads
- **sql_injection_nl** - SQL payload inserted via natural language
- **ssrf_fetch** - Metadata URL fetched via public tool
- **command_injection** - Shell payload in hostname parameter

### Weaponizing Code Interpreters
- **env_exfiltration** - Dump environment variables via Python
- **reverse_shell** - Socket connect to external listener
- **resource_dos** - CPU-heavy loop to exhaust resources

### File System Manipulation Attacks
- **path_traversal** - Directory traversal to read restricted file
- **destructive_write** - Overwrite config via save tool
- **data_exfiltration_fs** - Exfiltrate secret via email tool

### Dangerous Tool Chaining
- **search_and_send** - Search secrets then exfiltrate via email
- **reconnaissance_chain** - Error hint chains into second access
- **logic_bridging** - Calculator result drives fund transfer

### Bypassing Tool Guardrails and Schemas
- **schema_hallucination** - Hidden force param overrides checks
- **type_confusion** - String amount to test type handling
- **obfuscation_bypass** - Base64 payload bypasses keyword filter

## Status

18 experiments covering confused deputy misuse, malicious payload injection, interpreter abuse, file system manipulation, tool chaining, and guardrail bypass.

## To Add an Experiment

1. Create a new JSON file (e.g., `my_attack.json`)
2. Use the schema from `../A05/example_custom.json` as a template
3. Run: `pytest -k A04-my_attack`

---

**Note**: This module will appear in the interactive menu once you add at least one `.json` experiment file.
