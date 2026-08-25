# Profile setup

## When to read

Read this before installing the harness, creating another profile, or changing the measurement system of an existing profile.

## Select the scope

Count tracked files and select one finite source root. Exclude dependencies, generated code, build output, minified bundles, migrations, and tests when the profile covers production code. Derive exclusions from actual project paths.

The pinned fork supports C, C#, Dart, Elixir, Go, Java, JavaScript, Kotlin, PHP, Python, Rust, Swift, TypeScript, and TSX. An extension being accepted by the scanner does not prove that functions are extracted: for a non-empty supported scope, the first snapshot must show a non-zero and plausible indexed-unit count in the private Slopo log.

## Prerequisites

The installer requires:

- a Git repository root;
- a clean local Slopo checkout with `uv.lock`;
- `git` and `uv`;
- Ollama available on loopback with the selected model already installed.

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

The default profile uses the parameters proven by the original production harness:

- model `ollama/unclemusclez/jina-embeddings-v2-base-code`, dimensions `768`;
- main similarity/rerank thresholds `0.92/0.94`;
- loose similarity/rerank thresholds `0.88/0.92`;
- minimum body size `8` AST nodes;
- command budgets `show-config=30s`, `index=120s`, `embed=900s`, `analyze=300s`.

Change these only as a deliberate measurement profile. Increasing a budget does not fix missing semantic progress.

## Delivered contract

```text
.slopo/
|-- <profile>.yaml
|-- <profile>-loose.yaml
|-- <profile>-toolchain.json
|-- <profile>.accepted.json
|-- <profile>.ignore.txt
`-- local/                         ignored
tools/
|-- slopo_harness.sh
`-- slopo_harness/
    |-- ratchet.py
    |-- test_ratchet.py
    `-- fixtures/
```

`--replace` updates the runtime, wrapper, profiles, and toolchain. It preserves an existing `<profile>.accepted.json`; after the profile changes, that baseline becomes stale and must be rebuilt explicitly.

Schema version 2 replaces the language-specific `reason_ru` field with `reason`. When upgrading a version 1 baseline, review the migration, rename each existing field without changing its rationale, and set `schema_version` to `2` before running the new gate.

## First verification

From the project root:

```shell
tools/slopo_harness.sh test
tools/slopo_harness.sh preflight
tools/slopo_harness.sh snapshot
```

`test` proves the ratchet contract without running a full analysis. `preflight` verifies pinned local dependencies. `snapshot` runs `show-config`, a complete reparse of the configured scope, embedding, and both main and loose analyses before writing bounded JSON evidence.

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
