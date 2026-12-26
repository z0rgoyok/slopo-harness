#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any


PROFILE_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]*")
EXTENSION_PATTERN = re.compile(r"\.[A-Za-z0-9]+")
DEFAULT_MODEL = "ollama/hf.co/jinaai/jina-code-embeddings-0.5b-GGUF:Q8_0"
DEFAULT_DIMENSIONS = 256
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"


class InstallError(ValueError):
    pass


def _run(arguments: list[str], *, cwd: Path | None = None) -> str:
    try:
        result = subprocess.run(
            arguments,
            cwd=cwd,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        details = getattr(error, "stderr", "") or getattr(error, "stdout", "")
        raise InstallError(f"Command failed: {arguments[0]}: {str(details).strip()[-1000:]}") from error
    return result.stdout.strip()


def _relative_repository_path(repository: Path, raw: str, label: str, *, directory: bool) -> str:
    path = Path(raw)
    absolute = (repository / path).resolve() if not path.is_absolute() else path.resolve()
    try:
        relative = absolute.relative_to(repository)
    except ValueError as error:
        raise InstallError(f"{label} must be located within the target repository") from error
    if directory and not absolute.is_dir():
        raise InstallError(f"{label} does not exist: {absolute}")
    return relative.as_posix() or "."


def _quoted(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _profile_yaml(
    *,
    profile: str,
    source: str,
    excludes: list[str],
    extensions: list[str],
    model: str,
    dimensions: int,
    analyze_similarity: float,
    analyze_rerank: float,
    review_similarity: float,
    review_rerank: float,
    body_node_count: int,
    block_node_count: int,
    loose: bool,
) -> bytes:
    report_suffix = "-report-loose" if loose else "-report"
    lines = [
        f"# Profile {profile} defines one cohesive production-code scope and runs from the repository root.",
        f"source_dir: {_quoted(source)}",
        "",
        "source_dir_exclude:",
    ]
    lines.extend(f"  - {_quoted(pattern)}" for pattern in excludes)
    if not excludes:
        lines[-1] = "source_dir_exclude: []"
    lines.extend(["", "include_file_extensions:"])
    lines.extend(f"  - {_quoted(extension)}" for extension in extensions)
    lines.extend(
        [
            "",
            f"db_file: {_quoted(f'.slopo/local/{profile}.db')}",
            f"report_dir: {_quoted(f'.slopo/local/{profile}{report_suffix}')}",
            f"ignore_file: {_quoted(f'.slopo/{profile}.ignore.txt')}",
            f"agent_log_file: {_quoted(f'.slopo/local/{profile}-agent.log')}",
            "",
            f"embedding_model: {_quoted(model)}",
            f"embedding_dimensions: {dimensions}",
            "",
            f"analyze_similarity_threshold: {analyze_similarity}",
            f"analyze_rerank_threshold: {analyze_rerank}",
            f"review_similarity_threshold: {review_similarity}",
            f"review_rerank_threshold: {review_rerank}",
            f"body_node_count_threshold: {body_node_count}",
            f"block_node_count_threshold: {block_node_count}",
            "",
        ]
    )
    return "\n".join(lines).encode()


def _canonical_model(name: str) -> str:
    model = name.removeprefix("ollama/").casefold()
    if ":" not in model.rsplit("/", 1)[-1]:
        model = f"{model}:latest"
    return model


def _ollama_digest(url: str, installed_model: str) -> str:
    request = urllib.request.Request(f"{url.rstrip('/')}/api/tags", method="GET")
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            payload = json.load(response)
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as error:
        raise InstallError(f"Ollama is unavailable at {url}: {error}") from error
    models = payload.get("models") if isinstance(payload, dict) else None
    if not isinstance(models, list):
        raise InstallError("Ollama returned an invalid model list")
    wanted = _canonical_model(installed_model)
    for item in models:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        if _canonical_model(item["name"]) == wanted and isinstance(item.get("digest"), str):
            digest = item["digest"]
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                return digest
    raise InstallError(f"Pinned Ollama model is not installed: {installed_model}")


def _digest(*parts: str) -> str:
    return f"sha256:{hashlib.sha256(chr(0).join(parts).encode()).hexdigest()}"


def _write(path: Path, content: bytes, *, replace: bool) -> None:
    if path.exists() and not replace:
        raise InstallError(f"File already exists; review it or pass --replace: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as stream:
        temporary = Path(stream.name)
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.chmod(0o755 if path.suffix == ".sh" else 0o644)
    temporary.replace(path)


def _wrapper(profile: str, default_slopo_source: str) -> bytes:
    return f'''#!/usr/bin/env bash
set -euo pipefail

ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
PROFILE="${{SLOPO_PROFILE:-{profile}}}"
SLOPO_SOURCE="${{SLOPO_SOURCE:-$ROOT/{default_slopo_source}}}"
export SLOPO_SOURCE
RATCHET="$ROOT/tools/slopo_harness/ratchet.py"
RUNNER=(uv run --offline --locked --project "$SLOPO_SOURCE" python "$RATCHET")
TOOLCHAIN="$ROOT/.slopo/$PROFILE-toolchain.json"
MAIN="$ROOT/.slopo/$PROFILE.yaml"
LOOSE="$ROOT/.slopo/$PROFILE-loose.yaml"
REGISTRY="$ROOT/.slopo/$PROFILE.accepted.json"
MANIFEST="$ROOT/.slopo/local/$PROFILE-current.json"
EVIDENCE="$ROOT/.slopo/local/$PROFILE-evidence.json"
PROPOSAL="$ROOT/.slopo/local/$PROFILE-reviewed-proposal.json"

case "${{1:-}}" in
  preflight)
    exec "${{RUNNER[@]}}" preflight --toolchain "$TOOLCHAIN" --main-config "$MAIN" --loose-config "$LOOSE"
    ;;
  snapshot)
    exec "${{RUNNER[@]}}" snapshot --toolchain "$TOOLCHAIN" --main-config "$MAIN" --loose-config "$LOOSE" --manifest "$MANIFEST" --evidence "$EVIDENCE"
    ;;
  gate)
    exec "${{RUNNER[@]}}" gate --toolchain "$TOOLCHAIN" --main-config "$MAIN" --loose-config "$LOOSE" --registry "$REGISTRY" --manifest "$MANIFEST" --evidence "$EVIDENCE"
    ;;
  review)
    shift
    BASE="${{1:-HEAD}}"
    exec "${{RUNNER[@]}}" review --toolchain "$TOOLCHAIN" --main-config "$MAIN" --loose-config "$LOOSE" --base "$BASE"
    ;;
  propose)
    shift
    exec "${{RUNNER[@]}}" propose-baseline --repository-root "$ROOT" --manifest "$MANIFEST" --registry "$REGISTRY" --output "$PROPOSAL" "$@"
    ;;
  update)
    [[ -n "${{2:-}}" ]] || {{ echo 'usage: tools/slopo_harness.sh update sha256:<profile>' >&2; exit 2; }}
    exec "${{RUNNER[@]}}" update-baseline --repository-root "$ROOT" --manifest "$MANIFEST" --proposal "$PROPOSAL" --registry "$REGISTRY" --confirm-profile "$2"
    ;;
  test)
    cd "$ROOT"
    exec uv run --offline --locked --project "$SLOPO_SOURCE" python -m unittest tools.slopo_harness.test_ratchet
    ;;
  *)
    echo 'usage: tools/slopo_harness.sh preflight|snapshot|gate|review [base]|propose|update|test' >&2
    exit 2
    ;;
esac
'''.encode()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Install a verifiable Slopo 0.9.1 ratchet into a Git repository.")
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--extension", action="append", required=True)
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument("--slopo-source", type=Path)
    parser.add_argument("--ollama-url", default=os.environ.get("OLLAMA_API_BASE", DEFAULT_OLLAMA_URL))
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--dimensions", type=int, default=DEFAULT_DIMENSIONS)
    parser.add_argument("--similarity", type=float, default=0.92)
    parser.add_argument("--rerank", type=float, default=0.94)
    parser.add_argument("--loose-similarity", type=float, default=0.88)
    parser.add_argument("--loose-rerank", type=float, default=0.92)
    parser.add_argument("--review-similarity", type=float, default=0.88)
    parser.add_argument("--review-rerank", type=float, default=0.92)
    parser.add_argument("--body-node-count", type=int, default=8)
    parser.add_argument("--block-node-count", type=int, default=60)
    parser.add_argument("--replace", action="store_true")
    return parser


def main() -> int:
    args = _parser().parse_args()
    try:
        repository = args.project_root.expanduser().resolve()
        git_root = Path(_run(["git", "-C", str(repository), "rev-parse", "--show-toplevel"])).resolve()
        if repository != git_root:
            raise InstallError("--project-root must point to the root of a Git repository")
        if PROFILE_PATTERN.fullmatch(args.profile) is None:
            raise InstallError("--profile allows lowercase ASCII letters, digits, hyphens, and underscores")
        source = _relative_repository_path(repository, args.source, "--source", directory=True)
        extensions = sorted(set(args.extension))
        if any(EXTENSION_PATTERN.fullmatch(extension) is None for extension in extensions):
            raise InstallError("Each --extension must look like .py or .ts")
        for pattern in args.exclude:
            pure = PurePosixPath(pattern)
            if pure.is_absolute() or ".." in pure.parts or "\n" in pattern or "\r" in pattern:
                raise InstallError(f"Invalid Slopo exclusion pattern: {pattern}")
        slopo_source = args.slopo_source or (
            Path(os.environ["SLOPO_SOURCE"]) if os.environ.get("SLOPO_SOURCE") else None
        )
        if slopo_source is None:
            raise InstallError("Pass --slopo-source or set SLOPO_SOURCE to a pinned Slopo checkout")
        slopo_source = slopo_source.expanduser().resolve()
        if not slopo_source.is_dir():
            raise InstallError(f"Slopo checkout does not exist: {slopo_source}")
        slopo_revision = _run(["git", "-C", str(slopo_source), "rev-parse", "HEAD"])
        slopo_origin = _run(["git", "-C", str(slopo_source), "remote", "get-url", "origin"])
        if _run(["git", "-C", str(slopo_source), "status", "--porcelain"]):
            raise InstallError("Slopo checkout contains uncommitted changes")
        version_output = _run(
            ["uv", "run", "--offline", "--locked", "--project", str(slopo_source), "slopo", "--version"]
        )
        match = re.fullmatch(r"Slopo (\S+)", version_output.splitlines()[0])
        if match is None:
            raise InstallError(f"Could not determine the Slopo version: {version_output}")
        installed_model = _canonical_model(args.model)
        model_digest = _ollama_digest(args.ollama_url, installed_model)
        main_yaml = _profile_yaml(
            profile=args.profile,
            source=source,
            excludes=args.exclude,
            extensions=extensions,
            model=args.model,
            dimensions=args.dimensions,
            analyze_similarity=args.similarity,
            analyze_rerank=args.rerank,
            review_similarity=args.review_similarity,
            review_rerank=args.review_rerank,
            body_node_count=args.body_node_count,
            block_node_count=args.block_node_count,
            loose=False,
        )
        loose_yaml = _profile_yaml(
            profile=args.profile,
            source=source,
            excludes=args.exclude,
            extensions=extensions,
            model=args.model,
            dimensions=args.dimensions,
            analyze_similarity=args.loose_similarity,
            analyze_rerank=args.loose_rerank,
            review_similarity=args.review_similarity,
            review_rerank=args.review_rerank,
            body_node_count=args.body_node_count,
            block_node_count=args.block_node_count,
            loose=True,
        )
        relative_slopo = os.path.relpath(slopo_source, repository).replace(os.sep, "/")
        toolchain: dict[str, Any] = {
            "schema_version": 2,
            "slopo": {
                "version": match.group(1),
                "git_revision": slopo_revision,
                "git_origin": slopo_origin,
                "source_env": "SLOPO_SOURCE",
                "default_source_relative_to_repository": relative_slopo,
            },
            "ollama": {
                "slopo_model": args.model,
                "installed_model": installed_model,
                "model_digest": model_digest,
                "url_env": "OLLAMA_API_BASE",
                "default_url": args.ollama_url,
            },
            "runtime": {
                "native_timeouts_seconds": {"index": 120, "embed": 900, "analyze": 300, "review": 120},
                "scope_probe_timeout_seconds": 30,
                "native_command_output_max_bytes": 4 * 1024 * 1024,
            },
            "profiles": {
                "main": {"path": f".slopo/{args.profile}.yaml", "sha256": hashlib.sha256(main_yaml).hexdigest()},
                "loose": {"path": f".slopo/{args.profile}-loose.yaml", "sha256": hashlib.sha256(loose_yaml).hexdigest()},
            },
            "evidence": {"max_findings": 50, "max_bytes": 256 * 1024},
        }
        canonical = json.dumps(toolchain, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        profile_fingerprint = _digest("slopo-ratchet-profile-v1", canonical)
        registry = {
            "schema_version": 2,
            "profile_fingerprint": profile_fingerprint,
            "accepted_clusters": [],
        }
        assets = Path(__file__).resolve().parent.parent / "assets" / "harness"
        runtime = repository / "tools" / "slopo_harness"
        for source_path in sorted(assets.rglob("*")):
            if source_path.is_dir() or "__pycache__" in source_path.parts:
                continue
            destination = runtime / source_path.relative_to(assets)
            content = source_path.read_bytes()
            if source_path.name == "ratchet.py":
                content = content.replace(b"semantic-duplication", args.profile.encode())
            elif source_path.name == "test_ratchet.py":
                test_source = content.decode()
                test_source = test_source.replace("template-profile", args.profile)
                test_source = test_source.replace("semantic-duplication.lock", f"{args.profile}.lock")
                test_source = test_source.replace(
                    'REPOSITORY_ROOT.parent / "vendor" / "slopo"',
                    'Path(os.environ["SLOPO_SOURCE"])',
                )
                content = test_source.encode()
            _write(destination, content, replace=args.replace)
        slopo_root = repository / ".slopo"
        _write(slopo_root / f"{args.profile}.yaml", main_yaml, replace=args.replace)
        _write(slopo_root / f"{args.profile}-loose.yaml", loose_yaml, replace=args.replace)
        _write(
            slopo_root / f"{args.profile}-toolchain.json",
            (json.dumps(toolchain, ensure_ascii=False, indent=2) + "\n").encode(),
            replace=args.replace,
        )
        registry_path = slopo_root / f"{args.profile}.accepted.json"
        if not registry_path.exists():
            _write(registry_path, (json.dumps(registry, ensure_ascii=False, indent=2) + "\n").encode(), replace=False)
        ignore_path = slopo_root / f"{args.profile}.ignore.txt"
        if not ignore_path.exists():
            _write(ignore_path, b"", replace=False)
        _write(repository / "tools" / "slopo_harness.sh", _wrapper(args.profile, relative_slopo), replace=args.replace)
        gitignore = repository / ".gitignore"
        existing = gitignore.read_text(encoding="utf-8") if gitignore.exists() else ""
        ignored_lines = existing.splitlines()
        missing_ignores = [
            pattern
            for pattern in (".slopo/local/", "tools/slopo_harness/__pycache__/")
            if pattern not in ignored_lines
        ]
        if missing_ignores:
            separator = "" if not existing or existing.endswith("\n") else "\n"
            addition = "".join(f"{pattern}\n" for pattern in missing_ignores)
            _write(gitignore, f"{existing}{separator}{addition}".encode(), replace=True)
        print(json.dumps({"status": "installed", "profile": args.profile, "profile_fingerprint": profile_fingerprint}))
        return 0
    except InstallError as error:
        print(f"slopo-harness: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
