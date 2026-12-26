# Slopo Harness

An Agent Skill and a self-contained, versioned harness for preventing unreviewed growth of exact and semantic code duplication with **Slopo 0.9.1** and local CPU **Jina Code 0.5B (256-dim)** embeddings.

The harness enforces a **two-stage analysis workflow**:
1. **Stage 1 (Candidate discovery):** local 256-dim embeddings (main + loose thresholds) + Slopo exact `body_hash`, AST/block extraction, and distance reranking, backed by a persistent incremental SQLite cache (no full re-embed on every run, no separate vector DB).
2. **Stage 2 (SSOT verification):** a developer or LLM agent opens the full functions and call sites to verify true SSOT violations vs intentional similarity, low-signal boilerplate, or explicitly accepted debt — **never auto-accepting by score**.

Once installed, the target project's quality gate does not depend on this skill being present on the machine.

## Why this exists

A one-off duplication report becomes stale immediately. A useful project-level control needs:

- a pinned Slopo 0.9.1 revision and local Ollama model digest;
- incremental SQLite caching with SHA-256 content-change invalidation (fast warm `gate` & diff-friendly `review`);
- stable main and loose analysis profiles sharing one embedding database;
- multi-profile isolation and bounded (`<= 256 KiB`), machine-readable JSON evidence without leaking source bodies;
- lineage for moved, added, removed, and unchanged cluster members;
- a versioned baseline that `gate` and `review` cannot rewrite;
- an explicit review workflow for changing that baseline.

## Repository contents

```text
SKILL.md                              Agent Skill entrypoint
scripts/install_harness.py            project installer
assets/harness/ratchet.py             versioned runtime copied into a project
assets/harness/test_ratchet.py        contract test suite copied with the runtime
references/setup.md                   scope selection, local CPU setup, and installation
references/baseline-workflow.md       two-stage review and baseline lifecycle
```

## Requirements

- Git
- [`uv`](https://docs.astral.sh/uv/)
- a clean local checkout of [z0rgoyok/slopo](https://github.com/z0rgoyok/slopo) (`v0.9.1-dart`) with its lockfile
- Ollama listening on loopback (`http://127.0.0.1:11434`) with the local CPU 256-dim model installed:

```shell
ollama pull hf.co/jinaai/jina-code-embeddings-0.5b-GGUF:Q8_0
```

The installer is deliberately offline with respect to dependencies: it does not clone Slopo, start Ollama, or pull a model.

## Install the Agent Skill

The prompts below work with [Codex](https://developers.openai.com/codex/skills/), [Claude Code](https://code.claude.com/docs/en/skills), [Cursor](https://cursor.com/docs/skills), [Gemini CLI](https://geminicli.com/docs/cli/using-agent-skills/), and [GitHub Copilot](https://docs.github.com/en/copilot/concepts/agents/about-agent-skills).

### Personal installation

Paste this prompt into the agent to make the skill available in every project:

```text
Install the Agent Skill from https://github.com/z0rgoyok/slopo-harness for my user account. Use this agent's standard personal skills directory and install the complete repository, including SKILL.md, scripts, assets, references, and agent metadata. Do not modify the current project. Review the skill before enabling it, verify that the agent discovers slopo-harness, and tell me whether I need to reload or restart the agent.
```

### Project installation

Paste this prompt into the agent to share the skill through the current repository:

```text
Install the Agent Skill from https://github.com/z0rgoyok/slopo-harness in this repository. Use this agent's standard project-scoped skills directory and preserve the complete skill, including SKILL.md, scripts, assets, references, and agent metadata. Do not modify unrelated files. Review the skill before enabling it, verify that the agent discovers slopo-harness, and show me every file added to the repository.
```

## Install the harness into a project

Choose one cohesive production source root and create one profile for it:

```shell
python3 <skill-root>/scripts/install_harness.py \
  --project-root /absolute/path/to/project \
  --profile backend-python \
  --source services/backend/src \
  --extension .py \
  --exclude '**/tests/**' \
  --exclude '**/test_*.py' \
  --exclude '**/migrations/**' \
  --slopo-source /absolute/path/to/slopo
```

Use separate profiles for different applications, languages, generated code, and test infrastructure. Repeat `--extension` only for extensions that belong to the same architectural scope.

## Establish the first baseline

Run the copied contract tests and verify the pinned local dependencies:

```shell
tools/slopo_harness.sh test
tools/slopo_harness.sh preflight
```

Then use the finite review loop:

```shell
tools/slopo_harness.sh snapshot
tools/slopo_harness.sh propose
```

Review every `unclassified` entry in `.slopo/local/<profile>-reviewed-proposal.json`. Refactor confirmed shared knowledge, or record a justified classification and owner for intentional similarity, low-signal code, or explicitly accepted existing debt.

When no candidate remains unclassified:

```shell
tools/slopo_harness.sh update 'sha256:<profile-fingerprint>'
tools/slopo_harness.sh gate
```

For fast diff-scoped feedback during editing without re-analyzing the whole codebase:

```shell
tools/slopo_harness.sh review        # against HEAD
tools/slopo_harness.sh review main   # against main
```

## Add it to the project quality gate

After the first reviewed baseline is green, add these commands to the project's canonical quality workflow:

```shell
tools/slopo_harness.sh test
tools/slopo_harness.sh gate
```

Do not convert missing Slopo or Ollama dependencies into a silent skip. Use a local quality workflow or a dedicated CI runner that owns those dependencies.

## Safety and reproducibility

- Source code is embedded locally via loopback Ollama (`embedding_params` is forbidden so endpoint overrides cannot redirect code remotely).
- Databases, cache markers, reports, manifests, proposals, evidence, and logs stay under ignored `.slopo/local/` paths with private permissions (`0700`/`0600`) and multi-profile collision guards.
- Cache markers are unlinked before SQLite mutations and rewritten only after full scan + source integrity verification, so interrupted runs always rebuild cleanly.
- The checked-in native ignore file remains empty so reviewed clusters cannot disappear from future analysis.
- `gate` and `review` never mutate the accepted baseline.
- Baseline updates re-check Git state, exact source scope, source content, and the pinned profile.
- Command output, evidence size (`<= 256 KiB`), finding count, and execution time have finite limits.
- A model, dimensions, parser/block threshold, source scope, or Slopo revision change defines a new measurement system and requires a new baseline.

## Default profile

- model: `ollama/hf.co/jinaai/jina-code-embeddings-0.5b-GGUF:Q8_0`
- embedding dimensions: `256`
- main `analyze_similarity_threshold` / `analyze_rerank_threshold`: `0.92` / `0.94`
- loose `analyze_similarity_threshold` / `analyze_rerank_threshold`: `0.88` / `0.92`
- diff-review `review_similarity_threshold` / `review_rerank_threshold`: `0.88` / `0.92`
- `body_node_count_threshold: 8`, `block_node_count_threshold: 60`
- command budgets: `index=120s`, `embed=900s`, `analyze=300s`, `review=120s`

See [setup](references/setup.md) for scope and installation details, and [baseline workflow](references/baseline-workflow.md) for the complete review contract.
