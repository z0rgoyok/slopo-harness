# Profile setup

## When to read

Read this before installing the harness, creating another profile, or changing the measurement system of an existing profile.

## Select the scope

Count tracked files and select one finite source root. Exclude dependencies, generated code, build output, minified bundles, migrations, and tests when the profile covers production code. Derive exclusions from actual project paths.

The pinned Slopo 0.9.1 fork supports C, C++, C#, Dart, Elixir, Go, Java, JavaScript, Kotlin, PHP, Python (including data-only `@dataclass` schemas), Ruby, Rust, Swift, TypeScript, and TSX. An extension being accepted by the scanner does not prove that functions are extracted: for a non-empty supported scope, the first snapshot must show a non-zero and plausible indexed-unit count in the private Slopo log.

## Prerequisites

The installer requires:

- a Git repository root;
- a clean local Slopo 0.9.1 checkout (`v0.9.1-dart`) with `uv.lock`;
- `git` and `uv`;
- Ollama (v0.12+ / 0.24+) running on loopback with local CPU **Jina Code 0.5B (256-dim)** installed:

```shell
ollama pull hf.co/jinaai/jina-code-embeddings-0.5b-GGUF:Q8_0
```

Why `Jina Code 0.5B (256)` on local CPU:
- Native Matryoshka 256-dim vectors (`embedding_dimensions: 256`) returned L2-normalized directly from Ollama `/api/embed` — fast on CPU (~531 MB Q8_0 GGUF, ~75 units/s on Apple Silicon) with strong clone-vs-unrelated cosine separation.
- Slopo 0.9.1 stores embeddings in a single local SQLite database keyed by `body_hash` — no separate vector DB, and incremental runs only parse changed files and embed newly changed `body_hash` units.

The installer reads the local Ollama inventory, Slopo Git revision and origin, and `slopo --version`. It does not clone, download, or start dependencies.

## Install

Example for a Python backend:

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

Repeat `--extension` for tightly related extensions. Use separate profiles for different applications, languages, and production/test scopes.

The default profile uses Slopo 0.9.1 keys and local 256-dim embeddings:

- model: `ollama/hf.co/jinaai/jina-code-embeddings-0.5b-GGUF:Q8_0`, `embedding_dimensions: 256` (`embedding_params` omitted/forbidden so local Ollama endpoint binding cannot be overridden);
- main `analyze_similarity_threshold` / `analyze_rerank_threshold`: `0.92` / `0.94`;
- loose `analyze_similarity_threshold` / `analyze_rerank_threshold`: `0.88` / `0.92`;
- diff-review `review_similarity_threshold` / `review_rerank_threshold`: `0.88` / `0.92`;
- `body_node_count_threshold: 8`, `block_node_count_threshold: 60`;
- command budgets: `index=120s`, `embed=900s`, `analyze=300s`, `review=120s`.

Change thresholds only as a deliberate measurement profile (Stage 1 recall net vs Stage 2 review volume). Increasing a timeout budget does not fix missing semantic progress.

## Delivered contract

```text
.slopo/
|-- <profile>.yaml
|-- <profile>-loose.yaml
|-- <profile>-toolchain.json
|-- <profile>.accepted.json
|-- <profile>.ignore.txt
`-- local/                         ignored (DB, cache marker, reports, logs, lock)
tools/
|-- slopo_harness.sh
`-- slopo_harness/
    |-- ratchet.py
    |-- test_ratchet.py
    `-- fixtures/
```

`--replace` updates the runtime, wrapper, profiles, and toolchain. It preserves an existing `<profile>.accepted.json`; after the profile changes, that baseline becomes stale and must be rebuilt explicitly.

## First verification

From the project root:

```shell
tools/slopo_harness.sh test
tools/slopo_harness.sh preflight
tools/slopo_harness.sh snapshot
```

`test` proves the ratchet contract without running a full analysis. `preflight` verifies pinned local dependencies. `snapshot` validates both YAML configs, updates the incremental SQLite index (re-parsing only files whose SHA-256 content changed and embedding only new `body_hash` units), and runs main + loose analyses before writing bounded JSON evidence.

For fast diff-scoped feedback during active development, run:

```shell
tools/slopo_harness.sh review        # compares working tree against HEAD
tools/slopo_harness.sh review main   # compares working tree against main
```

Verify that local artifacts stay outside Git:

```shell
git status --short
git check-ignore .slopo/local/<profile>-evidence.json
```

## Quality-workflow integration

After establishing and verifying the baseline, add these commands to the existing local CI or task runner:

```shell
tools/slopo_harness.sh test
tools/slopo_harness.sh gate
```

The gate expects prepared local Slopo and Ollama dependencies. If central CI does not own them, use the canonical local quality workflow or a dedicated runner. A silent skip on missing dependencies breaks the ratchet.
