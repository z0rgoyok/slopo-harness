# Slopo Harness

A Codex skill and a self-contained, versioned harness for preventing unreviewed growth of exact and semantic code duplication.

Slopo finds candidates. A reviewer decides whether the similarity represents shared knowledge, intentional duplication, accepted debt, or low-signal boilerplate. The ratchet then blocks every new, changed, or removed cluster until that decision is reviewed explicitly.

## Why this exists

A one-off duplication report becomes stale immediately. A useful project-level control needs more:

- a pinned Slopo revision and Ollama model digest;
- stable main and loose analysis profiles sharing one embedding database;
- proof that Slopo parsed the complete configured scope;
- bounded, machine-readable evidence without publishing source bodies;
- lineage for moved, added, removed, and unchanged cluster members;
- a versioned baseline that a normal quality gate cannot rewrite;
- an explicit review workflow for changing that baseline.

This repository packages that control as a reusable Codex skill and copies the runtime into each target repository. Once installed, the target project's quality gate does not depend on this skill being present on the machine.

## Repository contents

```text
SKILL.md                              Codex entrypoint
scripts/install_harness.py            project installer
assets/harness/ratchet.py             versioned runtime copied into a project
assets/harness/test_ratchet.py        51 contract tests copied with the runtime
references/setup.md                   scope selection and installation
references/baseline-workflow.md       review and baseline lifecycle
```

## Requirements

- Git
- [`uv`](https://docs.astral.sh/uv/)
- a clean local checkout of [z0rgoyok/slopo](https://github.com/z0rgoyok/slopo) with its lockfile
- Ollama listening on loopback with the selected embedding model already installed

The installer is deliberately offline with respect to dependencies: it does not clone Slopo, start Ollama, or pull a model.

## Install the Codex skill

Clone the repository into a discoverable Codex skills directory:

```shell
git clone https://github.com/z0rgoyok/slopo-harness.git ~/.codex/skills/slopo-harness
```

Then invoke it as `$slopo-harness`, or ask Codex to install or restore a persistent Slopo duplication ratchet in a project.

## Install the harness into a project

Choose one cohesive production source root and create one profile for it:

```shell
python3 ~/.codex/skills/slopo-harness/scripts/install_harness.py \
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

The installer adds:

```text
.slopo/
|-- <profile>.yaml
|-- <profile>-loose.yaml
|-- <profile>-toolchain.json
|-- <profile>.accepted.json
|-- <profile>.ignore.txt
`-- local/                         ignored, private runtime artifacts
tools/
|-- slopo_harness.sh
`-- slopo_harness/
    |-- ratchet.py
    |-- test_ratchet.py
    `-- fixtures/
```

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

The cycle is complete only when the gate returns `status=green` for the same source content and profile.

## Add it to the project quality gate

After the first reviewed baseline is green, add these commands to the project's canonical quality workflow:

```shell
tools/slopo_harness.sh test
tools/slopo_harness.sh gate
```

Do not convert missing Slopo or Ollama dependencies into a silent skip. Use a local quality workflow or a dedicated CI runner that owns those dependencies.

## Safety and reproducibility

- Source code is embedded through a local Ollama endpoint by default.
- Databases, reports, manifests, proposals, evidence, and logs stay under ignored `.slopo/local/` paths with private permissions.
- The checked-in native ignore file remains empty so reviewed clusters cannot disappear from future analysis.
- A gate never updates the accepted baseline.
- Baseline updates re-check Git state, the exact source scope, source content, and the pinned profile.
- Command output, evidence size, finding count, and execution time have finite limits.
- A model, dimensions, parser threshold, source scope, or Slopo revision change defines a new measurement system and requires a new baseline.

## Default profile

The installer defaults to the profile proven in the original production harness:

- model: `ollama/unclemusclez/jina-embeddings-v2-base-code`
- embedding dimensions: `768`
- main similarity/rerank thresholds: `0.92/0.94`
- loose similarity/rerank thresholds: `0.88/0.92`
- minimum body size: `8` AST nodes
- command budgets: `show-config=30s`, `index=120s`, `embed=900s`, `analyze=300s`

See [setup](references/setup.md) for scope and installation details, and [baseline workflow](references/baseline-workflow.md) for the complete review contract.
