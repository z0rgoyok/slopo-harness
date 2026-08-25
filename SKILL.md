---
name: slopo-harness
description: "Install or restore a verifiable Slopo ratchet in a Git repository: pinned profiles and toolchain, a local index, iterative manual cluster review, a versioned baseline, and a blocking quality gate. Use when a project needs persistent protection against growth in exact or semantic duplication; use semantic-duplication-audit for a one-off read-only audit."
---

# Slopo Harness

## Outcome

Connect one cohesive production-code scope to a reproducible duplication ratchet. Slopo produces candidates, a reviewer makes the architectural decision, and the gate blocks every new, changed, or removed cluster until the baseline is reviewed explicitly.

The harness never accepts similarity automatically and never treats a score as the probability of a defect.

## Workflow

1. Read the target repository instructions and record its Git root, revision, branch, and working-tree state.
2. Select one source root with one architectural role. Use separate profiles for production code, test infrastructure, generated code, different applications, and different languages.
3. Read [profile setup](references/setup.md), verify that the pinned Slopo checkout supports the required extensions, and run this skill's `scripts/install_harness.py`.
4. Review the target repository diff. The installer neither integrates the gate into CI nor replaces an existing baseline.
5. Run the copied contract tests and `preflight`. Then read [iterative baseline workflow](references/baseline-workflow.md) and bring the first gate to `green` by reviewing every candidate.
6. After the first reviewed baseline is green, add `tools/slopo_harness.sh test` and `tools/slopo_harness.sh gate` to the project's canonical quality workflow. Preserve the repository's established ordering of fast checks unless its instructions require another order.
7. Run the canonical project checks. Finish when the contract tests and gate are green, the versioned baseline matches the current scope, `.slopo/local/` is ignored, and the diff contains no local database, report, or source body copied from a Slopo report.

## Invariants

- Use local Ollama. Sending private code to a remote embedding provider requires the user's separate approval and a deliberate harness-contract change.
- Pin the Slopo Git revision and origin, model name and digest, both profile hashes, and finite command budgets.
- Keep the database, reports, manifest, proposal, evidence, and logs only under `.slopo/local/` with private permissions.
- Keep `<profile>.ignore.txt` empty. Reviewed similarities belong in `<profile>.accepted.json`; otherwise Slopo will hide their future composition.
- Never update the baseline from `gate`. Only `update` may change it, after the proposal is fully classified and source identity is revalidated.
- Do not create a shared helper merely because strings match. Extract one piece of knowledge only when it has a compatible owner and reason to change.
- Write each review `reason` in the language used for human-facing engineering documentation in the target repository. If the repository has no established language, use the operator's language.
- Treat a source root, model, dimensions, AST threshold, or Slopo revision change as a new measurement system that requires a complete new baseline.

## Delivered files

The installer copies a versioned runtime and its contract tests into `tools/slopo_harness/`, creates `tools/slopo_harness.sh`, and adds `.slopo/<profile>*`. The target gate no longer depends on this skill being installed on the machine.
