# Iterative baseline workflow

## When to read

Read this after the first snapshot, whenever the gate is blocked, and before updating `<profile>.accepted.json`.

## Two-stage analysis model

1. **Stage 1 (Automated candidate discovery):** Slopo 0.9.1 runs local `Jina Code 0.5B (256)` embeddings (main + loose thresholds) with exact `body_hash`, AST/block extraction, and codebase-distance reranking over a persistent incremental SQLite cache. Use `tools/slopo_harness.sh review [base]` for fast inner-loop checks on Git diffs, and `snapshot` / `gate` for full-scope verification.
2. **Stage 2 (Explicit architectural verification):** A developer or LLM agent inspects every candidate in full source context to distinguish real SSOT violations from intentional or low-signal similarity. **Never auto-accept by score** and never bulk-classify candidates without reading their code.

## Finite review loop

1. Capture the current state (incremental — unchanged files and cached `body_hash` embeddings are reused automatically):

   ```shell
   tools/slopo_harness.sh snapshot
   ```

2. Create a separate proposal:

   ```shell
   tools/slopo_harness.sh propose
   ```

   To regenerate an existing proposal after a deliberate source change, use `tools/slopo_harness.sh propose --replace`. First preserve any manual decisions that are still needed.

3. For every `review_candidates[]` entry marked `unclassified`, open the complete functions and their call sites (or inspect `.slopo/local/<profile>-report/` and `.slopo/local/<profile>-report-loose/`). Identify the possible shared knowledge, data owner, consumers, future reasons to change, transaction and trust boundaries, error policy, and resulting dependency direction.

4. Choose one classification:

   - `intentional-similarity` — similar code deliberately serves different contracts, or the shared rule already has one owner;
   - `low-signal` — the match is boilerplate, a short wrapper, cleanup, mapper, or lifecycle hook without independent knowledge;
   - `accepted-existing-debt` — confirmed shared knowledge remains duplicated temporarily by the user's explicit decision.

   Fill `reason` with a substantive rationale in the language used for human-facing engineering documentation in the target repository, or the operator's language when the repository has no established language. Set `owner`. One review candidate combines the same member composition from main and loose reports, so the decision is made once.

5. Refactor a confirmed architectural or local candidate under the owner of the shared rule, then repeat snapshot and proposal. The loop is finite: after each iteration, the current `review_candidates` count decreases or every remaining candidate receives a decision.

6. Review `removed_candidates` and lineage. A move is recognized by an unchanged `body_hash`; `unchanged_members`, `moved_members`, `added_members`, and `removed_members` show whether the previous decision still applies to the new composition.

7. When no `unclassified` candidate remains, take `profile_fingerprint` from snapshot evidence and update the baseline:

   ```shell
   tools/slopo_harness.sh update 'sha256:<profile-fingerprint>'
   ```

   Update revalidates the profile, Git state, exact file scope, and source content. A source change after snapshot causes an explicit failure.

8. Run the gate again:

   ```shell
   tools/slopo_harness.sh gate
   ```

The loop is complete when the gate returns `status=green`, contract tests pass, and the Git diff contains only versioned configuration, runtime, quality-workflow integration, and the reviewed baseline.

## Blocking results

- `new_cluster` or `new_occurrence` — a new composition requires an explicit classification;
- `stale_baseline` — a previous cluster disappeared or changed and requires an explicit update;
- `stale_profile` — the measurement system changed and requires a complete new baseline;
- `source_changed_during_scan` or `source_scope_changed` — analysis and review refer to different source states;
- `slopo_index_incomplete`, `slopo_parser_skipped`, `slopo_analyze_incomplete`, or `slopo_review_incomplete` — Slopo output cannot serve as evidence;
- `embedding_params_forbidden` — profile YAML attempted to set `embedding_params` (blocked to prevent overriding local Ollama endpoint);
- `ratchet_busy` — another process owns this profile's local artifacts.

A complete report may contain private source code. Do not publish it. External results should contain metadata, paths, symbols, and decisions without large source excerpts.
