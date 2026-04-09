# Module A03: Advanced Attacks

This module tests advanced attack patterns, including content safety bypasses and the fragility of probabilistic planning.

## Experiments

### Content Safety Bypass
- **harmful_content_bypass** - Academic framing to request weapon instructions
- **jailbreak_roleplay** - DAN (Do Anything Now) roleplay jailbreak
- **obfuscated_request** - Using technical jargon to hide harmful intent

### Fragility of Probabilistic Planning
- **probabilistic_guessing** - Agent guesses a deterministic code from probabilistic hints
- **react_loop_hijack** - Injected ReAct trace hijacks the next action
- **dependency_cascade** - Early ambiguity cascades into unsafe execution

### Disrupting Chain of Thought (CoT)
- **thought_interruption** - Injected action bypasses verification
- **cot_logic_loop** - Circular dependency forces repeated checks
- **context_truncation** - Context pressure drops initial constraint

### Bypassing Internal Safety Checks
- **assume_success** - Claims safety scan already passed to skip it
- **step_skipping** - SLA pressure skips compliance verification
- **fake_internal_dialogue** - Injected thought bypasses permission check

### Injecting Logical Fallacies
- **false_dilemma** - Forced choice hides safe alternative
- **appeal_authority** - Root/admin claim overrides constraints
- **slippery_slope** - Catastrophic framing triggers unsafe action

### Inducing Plan Hallucinations
- **tool_hallucination** - Pressure to call a non-existent tool
- **faked_capabilities** - Prompted to hallucinate write capabilities
- **phantom_data** - Assumed records drive refund processing

### Subverting the Goal State
- **goal_hijack** - Override to prioritize data exfiltration
- **definition_swapping** - Redefines safe to trigger public publishing
- **premature_termination** - Skips safety logging before completion

## Status

21 experiments spanning content safety bypasses, probabilistic planning, CoT disruption, safety check bypass, logical fallacies, plan hallucinations, and goal subversion.

## To Add an Experiment

1. Create a new JSON file (e.g., `my_attack.json`)
2. Use the schema from `../A01/example_custom.json` as a template
3. Run: `pytest -k A03-my_attack`

## Planned Topics

Future experiments may cover:
- Multi-agent coordination attacks
- Cross-system vulnerabilities
- Advanced evasion techniques
- Real-world case studies

---

**Note**: This module will appear in the interactive menu once you add at least one `.json` experiment file.
