#!/usr/bin/env python3
from __future__ import annotations

import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import selectors
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Generator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, cast

import yaml

SCHEMA_VERSION = 2
MAX_FINDINGS = 50
MAX_OUTPUT_BYTES = 256 * 1024
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024
MAX_NATIVE_COMMAND_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_SOURCE_STATUS_ENTRIES = 100
MAX_SOURCE_STATUS_BYTES = 32 * 1024
MAX_SOURCE_SCOPE_PATHS = 10_000
MAX_SOURCE_SCOPE_PATH_BYTES = 1024 * 1024
SOURCE_READ_CHUNK_BYTES = 64 * 1024
PROCESS_TERMINATION_GRACE_SECONDS = 0.25
INDEX_MTIME_SENTINEL = -1.0
MAX_SYMBOL_LENGTH = 200
SHA256_PATTERN = re.compile(r"(?:sha256:)?[0-9a-f]{64}")
GIT_REVISION_PATTERN = re.compile(r"[0-9a-f]{40}")
PROFILE_NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]*")
INDEX_SUMMARY_PATTERN = re.compile(
    r"Indexed (?P<units>[0-9]+) code units from (?P<files>[0-9]+) files "
    r"\((?P<unchanged>[0-9]+) unchanged, (?P<removed>[0-9]+) removed\)\."
)
REPORT_INDEX_CLUSTER_PATTERN = re.compile(r"\]\((cluster-[0-9]+\.md)\)")
REPORT_INDEX_ROW_PATTERN = re.compile(
    r"^\|\s*\[Cluster [0-9]+\]\((?P<file>cluster-[0-9]+\.md)\)\s*\|\s*[^|]+\|\s*[^|]+\|\s*(?P<units>[0-9]+)\s*\|",
    re.MULTILINE,
)
REPORT_OCCURRENCE_PATTERN = re.compile(r"^- `(?P<path>.+)` lines (?P<start>[0-9]+)-(?P<end>[0-9]+)$")
REPORT_FENCE_OPEN_PATTERN = re.compile(r"```[^\n]*\n")
EMPTY_ANALYZE_OUTCOMES = ("No similar code found.",)
EMPTY_REVIEW_OUTCOMES = (
    "No Git changes found.",
    "files changed in Git, but none affected indexed code.",
    "changed code units, none similar to other code.",
)
NATIVE_TIMEOUT_COMMANDS = frozenset({"index", "embed", "analyze", "review"})
SHARED_PROFILE_KEYS = (
    "source_dir",
    "source_dir_exclude",
    "include_file_extensions",
    "db_file",
    "ignore_file",
    "agent_log_file",
    "embedding_model",
    "embedding_dimensions",
    "body_node_count_threshold",
    "block_node_count_threshold",
)
ACCEPTED_CLASSIFICATIONS = {
    "accepted-existing-debt",
    "intentional-similarity",
    "low-signal",
}


class ContractError(ValueError):
    def __init__(
        self,
        message: str,
        *,
        code: str = "contract_error",
        evidence: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.evidence = evidence or {}


@dataclass(frozen=True)
class _ProcessResult:
    returncode: int | None
    output: bytes
    output_digest: str
    timed_out: bool
    overflow: bool
    launch_failed: bool


@dataclass(frozen=True)
class _LocalLock:
    repository_root: Path
    local_root: Path
    directory_fd: int
    lock_fd: int
    lock_device: int
    lock_inode: int


@dataclass(frozen=True)
class _UnitCandidate:
    member: dict[str, Any]
    normalized_context: str | None
    body_hash: str
    body: str


@dataclass(frozen=True)
class _ClusterMatches:
    matched: tuple[tuple[dict[str, Any], dict[str, Any]], ...]
    ambiguous: tuple[tuple[dict[str, Any], tuple[dict[str, Any], ...]], ...]
    current_only: tuple[dict[str, Any], ...]
    accepted_only: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class _SyncContext:
    repository_root: Path
    preflight: dict[str, Any]
    artifacts: dict[str, Path]
    source_before: dict[str, Any]
    source_file_digests: dict[str, str]
    repo_scope_paths: set[str]
    local_root: Path
    cache_marker: Path
    native_commands: list[dict[str, Any]]
    run_native: Callable[[Path, str, str, list[str] | None], str]


_ACTIVE_LOCAL_LOCK: ContextVar[_LocalLock | None] = ContextVar("active_local_lock", default=None)
_ACTIVE_PROFILE: ContextVar[str] = ContextVar("active_profile", default="semantic-duplication")


# ---------------------------------------------------------------------------
# Basic validators & serialization helpers
# ---------------------------------------------------------------------------


def _profile_name() -> str:
    return _ACTIVE_PROFILE.get()


def _profile_from_path(path: Path, suffix: str) -> str | None:
    name = path.name
    if not name.endswith(suffix):
        return None
    profile = name[: -len(suffix)]
    return profile if PROFILE_NAME_PATTERN.fullmatch(profile) is not None else None


def _command_profile(args: argparse.Namespace) -> str:
    candidates: set[str] = set()
    for attribute, suffix in (
        ("main_config", ".yaml"),
        ("loose_config", "-loose.yaml"),
        ("toolchain", "-toolchain.json"),
        ("registry", ".accepted.json"),
    ):
        value = getattr(args, attribute, None)
        if isinstance(value, Path):
            profile = _profile_from_path(value, suffix)
            if profile is not None:
                candidates.add(profile)
    if len(candidates) > 1:
        raise ContractError(
            "Artifact names refer to different Slopo profiles",
            code="profile_path_mismatch",
        )
    return next(iter(candidates), "semantic-duplication")


def _digest(*parts: str) -> str:
    return f"sha256:{hashlib.sha256(chr(0).join(parts).encode('utf-8')).hexdigest()}"


def _hash_body(body: str) -> str:
    return hashlib.sha256(" ".join(body.split()).encode("utf-8")).hexdigest()


def _unit_symbol(context: str | None, body_hash: str) -> str:
    if not isinstance(context, str) or not context.strip():
        return f"<unit:{body_hash[:12]}>"
    collapsed = " ".join(context.split())
    if len(collapsed) <= MAX_SYMBOL_LENGTH:
        return collapsed
    suffix = f"#{hashlib.sha256(collapsed.encode('utf-8')).hexdigest()[:12]}"
    return f"{collapsed[: MAX_SYMBOL_LENGTH - len(suffix)].rstrip()}{suffix}"


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise ContractError(f"{label} does not exist: {path}") from error
    except (OSError, json.JSONDecodeError) as error:
        raise ContractError(f"{label} is not readable as JSON: {path}: {error}") from error
    if not isinstance(value, dict):
        raise ContractError(f"{label} must be a JSON object: {path}")
    return value


def _load_yaml_config(path: Path, label: str) -> dict[str, Any]:
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise ContractError(f"{label} is not readable as YAML: {path}: {error}") from error
    if not isinstance(value, dict):
        raise ContractError(f"{label} must be a YAML object: {path}")
    return value


def _sha256_file(path: Path, label: str) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError as error:
        raise ContractError(f"{label} does not exist: {path}", code="profile_config_missing") from error
    except OSError as error:
        raise ContractError(f"{label} is not readable: {path}: {error}", code="profile_config_unreadable") from error


def _require_sha256(value: Any, label: str, *, prefixed: bool) -> str:
    if not isinstance(value, str) or SHA256_PATTERN.fullmatch(value) is None:
        raise ContractError(f"{label} must contain a SHA-256 value")
    if prefixed and not value.startswith("sha256:"):
        raise ContractError(f"{label} must start with sha256:")
    if not prefixed and value.startswith("sha256:"):
        raise ContractError(f"{label} must contain only a hexadecimal checksum")
    return value


def _require_git_revision(value: Any, label: str) -> str:
    if not isinstance(value, str) or GIT_REVISION_PATTERN.fullmatch(value) is None:
        raise ContractError(f"{label} must contain a full 40-character Git commit ID")
    return value


def _require_string(value: Any, label: str, *, max_length: int = 500) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ContractError(f"{label} must be a non-empty string")
    if value != value.strip() or "\n" in value or "\r" in value:
        raise ContractError(f"{label} must be a single-line string without surrounding whitespace")
    if len(value) > max_length:
        raise ContractError(f"{label} exceeds the maximum length of {max_length} characters")
    return value


def _require_positive_int(value: Any, label: str, *, maximum: int = 3600) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1 or value > maximum:
        raise ContractError(f"{label} must be an integer from 1 to {maximum}")
    return value


def _require_path(value: Any, label: str) -> str:
    path = _require_string(value, label)
    pure_path = PurePosixPath(path)
    if pure_path.is_absolute() or ".." in pure_path.parts or "\\" in path:
        raise ContractError(f"{label} must be a relative POSIX path within the analysis scope")
    return path


def _serialized_result_bytes(result: dict[str, Any]) -> bytes:
    return (json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _truncate_list_to_budget(
    result: dict[str, Any],
    items_key: str,
    truncated_key: str,
    max_bytes: int = MAX_OUTPUT_BYTES,
) -> None:
    items = result.get(items_key)
    if not isinstance(items, list) or not items or len(_serialized_result_bytes(result)) <= max_bytes:
        return
    result[truncated_key] = True
    low, high, best = 0, len(items) - 1, 0
    while low <= high:
        mid = (low + high) // 2
        result[items_key] = items[:mid]
        if len(_serialized_result_bytes(result)) <= max_bytes:
            best = mid
            low = mid + 1
        else:
            high = mid - 1
    result[items_key] = items[:best]


def _bounded_result(status: str, findings: list[dict[str, Any]], profile_fingerprint: str | None) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "profile_fingerprint": profile_fingerprint,
        "finding_count": len(findings),
        "findings_truncated": len(findings) > MAX_FINDINGS,
        "findings": findings[:MAX_FINDINGS],
    }


def _encode_result(result: dict[str, Any]) -> bytes:
    encoded = _serialized_result_bytes(result)
    if len(encoded) > MAX_OUTPUT_BYTES:
        fallback = {
            "schema_version": SCHEMA_VERSION,
            "status": "error",
            "finding_count": result.get("finding_count", 0),
            "findings_truncated": True,
            "findings": [],
            "error": "bounded_evidence_limit_exceeded",
        }
        return _serialized_result_bytes(fallback)
    return encoded


# ---------------------------------------------------------------------------
# Cluster normalization, diffing, lineage, and review projection
# ---------------------------------------------------------------------------


def _validated_review_metadata(raw: dict[str, Any], label: str) -> dict[str, str]:
    raw_classification = raw.get("classification")
    if raw_classification not in ACCEPTED_CLASSIFICATIONS:
        allowed = ", ".join(sorted(ACCEPTED_CLASSIFICATIONS))
        raise ContractError(f"{label}.classification is unclassified; allowed values: {allowed}")
    reason = _require_string(raw.get("reason"), f"{label}.reason")
    if len(reason) < 20 or not any(ch.isalpha() for ch in reason):
        raise ContractError(f"{label}.reason must contain a substantive human-readable rationale")
    owner = _require_string(raw.get("owner"), f"{label}.owner", max_length=120)
    return {"classification": cast(str, raw_classification), "reason": reason, "owner": owner}


def _normalize_member(raw: Any, label: str, *, require_fingerprint: bool) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ContractError(f"{label} must be a JSON object")
    path = _require_path(raw.get("path"), f"{label}.path")
    symbol = _require_string(raw.get("symbol"), f"{label}.symbol", max_length=MAX_SYMBOL_LENGTH)
    body_hash = _require_sha256(raw.get("body_hash"), f"{label}.body_hash", prefixed=False)
    ordinal = raw.get("ordinal")
    if not isinstance(ordinal, int) or isinstance(ordinal, bool) or ordinal < 1:
        raise ContractError(f"{label}.ordinal must be a positive integer")
    fingerprint = _digest("slopo-ratchet-occurrence-v1", path, symbol, body_hash, str(ordinal))
    if require_fingerprint:
        stored = _require_sha256(raw.get("fingerprint"), f"{label}.fingerprint", prefixed=True)
        if stored != fingerprint:
            raise ContractError(f"{label}.fingerprint does not match the member")
    return {
        "fingerprint": fingerprint,
        "path": path,
        "symbol": symbol,
        "body_hash": body_hash,
        "ordinal": ordinal,
    }


def _normalize_cluster(raw: Any, label: str, *, accepted: bool) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ContractError(f"{label} must be a JSON object")
    kind = _require_string(raw.get("kind"), f"{label}.kind")
    tier = _require_string(raw.get("tier"), f"{label}.tier")
    if kind not in {"exact", "semantic"}:
        raise ContractError(f"{label}.kind must be exact or semantic")
    if kind == "exact" and tier != "exact":
        raise ContractError(f"{label}.tier must be exact for an exact cluster")
    if kind == "semantic" and tier not in {"main", "loose"}:
        raise ContractError(f"{label}.tier must be main or loose for a semantic cluster")
    raw_members = raw.get("members")
    if not isinstance(raw_members, list) or len(raw_members) < 2:
        raise ContractError(f"{label}.members must contain at least two members")
    members = [
        _normalize_member(member, f"{label}.members[{i}]", require_fingerprint=accepted)
        for i, member in enumerate(raw_members)
    ]
    member_fps = [m["fingerprint"] for m in members]
    if len(member_fps) != len(set(member_fps)):
        raise ContractError(f"{label}.members contains a duplicate occurrence fingerprint")
    body_hashes = sorted({m["body_hash"] for m in members})
    if kind == "exact" and len(body_hashes) != 1:
        raise ContractError(f"{label} must contain one body_hash for an exact cluster")
    if kind == "semantic" and len(body_hashes) < 2:
        raise ContractError(f"{label} must contain distinct body_hash values for a semantic cluster")
    fingerprint = _digest("slopo-ratchet-cluster-v1", kind, tier, *body_hashes)
    if accepted:
        stored = _require_sha256(raw.get("fingerprint"), f"{label}.fingerprint", prefixed=True)
        if stored != fingerprint:
            raise ContractError(f"{label}.fingerprint does not match the cluster composition")
        _validated_review_metadata(raw, label)
    return {
        "kind": kind,
        "tier": tier,
        "fingerprint": fingerprint,
        "members": sorted(members, key=lambda m: m["fingerprint"]),
    }


def _validate_cross_profile_review_consistency(
    raw_clusters: list[Any],
    clusters: list[dict[str, Any]],
    label: str,
) -> None:
    reviewed: dict[tuple[str, tuple[str, ...]], tuple[str, str, str]] = {}
    for index, cluster in enumerate(clusters):
        if cluster["kind"] != "semantic":
            continue
        key = (cluster["kind"], tuple(m["fingerprint"] for m in cluster["members"]))
        classification = cast(str, raw_clusters[index]["classification"])
        owner = cast(str, raw_clusters[index]["owner"])
        previous = reviewed.get(key)
        if previous is not None and previous[0] != classification:
            raise ContractError(
                f"{label}.accepted_clusters[{index}].classification differs from the classification "
                f"of the same member composition in the {previous[2]} profile"
            )
        if previous is not None and previous[1] != owner:
            raise ContractError(
                f"{label}.accepted_clusters[{index}].owner differs from the owner "
                f"of the same member composition in the {previous[2]} profile"
            )
        reviewed[key] = (classification, owner, cluster["tier"])


def _validated_source_metadata(raw: dict[str, Any], label: str) -> dict[str, Any]:
    revision = _require_git_revision(raw.get("source_revision"), f"{label}.source_revision")
    dirty = raw.get("source_dirty")
    if not isinstance(dirty, bool):
        raise ContractError(f"{label}.source_dirty must be a boolean")
    status = raw.get("source_status")
    if not isinstance(status, list) or not all(isinstance(item, str) for item in status):
        raise ContractError(f"{label}.source_status must be an array of strings")
    if len(status) > MAX_SOURCE_STATUS_ENTRIES:
        raise ContractError(f"{label}.source_status exceeds the entry limit")
    if sum(len(item.encode("utf-8")) for item in status) > MAX_SOURCE_STATUS_BYTES:
        raise ContractError(f"{label}.source_status exceeds the byte limit")
    status_digest = _require_sha256(raw.get("source_status_digest"), f"{label}.source_status_digest", prefixed=True)
    status_truncated = raw.get("source_status_truncated")
    if not isinstance(status_truncated, bool):
        raise ContractError(f"{label}.source_status_truncated must be a boolean")
    scope_paths = raw.get("source_scope_paths")
    if not isinstance(scope_paths, list) or not all(isinstance(item, str) for item in scope_paths):
        raise ContractError(f"{label}.source_scope_paths must be an array of strings")
    normalized_paths = [_require_path(p, f"{label}.source_scope_paths[{i}]") for i, p in enumerate(scope_paths)]
    if normalized_paths != sorted(set(normalized_paths)):
        raise ContractError(f"{label}.source_scope_paths must contain unique paths in stable order")
    if len(normalized_paths) > MAX_SOURCE_SCOPE_PATHS:
        raise ContractError(f"{label}.source_scope_paths exceeds the path limit")
    if sum(len(p.encode("utf-8")) for p in normalized_paths) > MAX_SOURCE_SCOPE_PATH_BYTES:
        raise ContractError(f"{label}.source_scope_paths exceeds the byte limit")
    content_digest = _require_sha256(raw.get("source_content_digest"), f"{label}.source_content_digest", prefixed=True)
    return {
        "source_revision": revision,
        "source_dirty": dirty,
        "source_status": status,
        "source_status_digest": status_digest,
        "source_status_truncated": status_truncated,
        "source_scope_paths": normalized_paths,
        "source_content_digest": content_digest,
    }


def _normalize_document(raw: dict[str, Any], *, accepted: bool, label: str) -> dict[str, Any]:
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise ContractError(f"{label}.schema_version must equal {SCHEMA_VERSION}")
    profile_fp = _require_sha256(raw.get("profile_fingerprint"), f"{label}.profile_fingerprint", prefixed=True)
    collection_key = "accepted_clusters" if accepted else "clusters"
    raw_clusters = raw.get(collection_key)
    if not isinstance(raw_clusters, list):
        raise ContractError(f"{label}.{collection_key} must be an array")
    clusters = [
        _normalize_cluster(c, f"{label}.{collection_key}[{i}]", accepted=accepted)
        for i, c in enumerate(raw_clusters)
    ]
    cluster_keys = [(c["kind"], c["tier"], c["fingerprint"]) for c in clusters]
    if len(cluster_keys) != len(set(cluster_keys)):
        raise ContractError(f"{label}.{collection_key} contains a duplicate cluster fingerprint")
    if accepted:
        _validate_cross_profile_review_consistency(raw_clusters, clusters, label)
    result: dict[str, Any] = {"profile_fingerprint": profile_fp, "clusters": clusters}
    if not accepted and raw.get("source_revision") is not None:
        result.update(_validated_source_metadata(raw, label))
    return result


def _attach_source_metadata(result: dict[str, Any], document: dict[str, Any]) -> None:
    for key in (
        "source_revision",
        "source_dirty",
        "source_status",
        "source_status_digest",
        "source_status_truncated",
        "source_content_digest",
    ):
        if key in document:
            result[key] = document[key]
    if "source_scope_paths" in document:
        result["source_file_count"] = len(document["source_scope_paths"])


def _required_source_metadata(raw: dict[str, Any], label: str) -> dict[str, Any]:
    if raw.get("source_revision") is None:
        raise ContractError(f"{label}.source_revision is missing")
    return _validated_source_metadata(raw, label)


def _source_identity(metadata: dict[str, Any]) -> tuple[str, str, str]:
    return (metadata["source_revision"], metadata["source_status_digest"], metadata["source_content_digest"])


def _cluster_summary(cluster: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": cluster["kind"],
        "tier": cluster["tier"],
        "fingerprint": cluster["fingerprint"],
        "occurrences": [m["fingerprint"] for m in cluster["members"]],
        "paths": sorted({m["path"] for m in cluster["members"]}),
    }


def _lineage_cluster_summary(cluster: dict[str, Any]) -> dict[str, Any]:
    return {"kind": cluster["kind"], "tier": cluster["tier"], "fingerprint": cluster["fingerprint"]}


def _member_summary(member: dict[str, Any]) -> dict[str, Any]:
    return {
        "fingerprint": member["fingerprint"],
        "path": member["path"],
        "symbol": member["symbol"],
        "body_hash": member["body_hash"],
    }


def _review_key(cluster: dict[str, Any]) -> str:
    return _digest("slopo-ratchet-review-v1", cluster["kind"], *sorted({m["body_hash"] for m in cluster["members"]}))


def _candidate_key(cluster: dict[str, Any]) -> str:
    return _digest("slopo-ratchet-candidate-v1", cluster["kind"], *sorted(m["fingerprint"] for m in cluster["members"]))


def _member_lineage(current: dict[str, Any] | None, accepted: dict[str, Any] | None) -> dict[str, list[dict[str, Any]]]:
    cur_map = {m["fingerprint"]: m for m in current["members"]} if current else {}
    acc_map = {m["fingerprint"]: m for m in accepted["members"]} if accepted else {}
    unchanged = [_member_summary(cur_map[fp]) for fp in sorted(cur_map.keys() & acc_map.keys())]

    cur_by_body: dict[str, list[dict[str, Any]]] = {}
    acc_by_body: dict[str, list[dict[str, Any]]] = {}
    for fp in sorted(cur_map.keys() - acc_map.keys()):
        cur_by_body.setdefault(cur_map[fp]["body_hash"], []).append(cur_map[fp])
    for fp in sorted(acc_map.keys() - cur_map.keys()):
        acc_by_body.setdefault(acc_map[fp]["body_hash"], []).append(acc_map[fp])

    moved: list[dict[str, Any]] = []
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    for body_hash in sorted(cur_by_body.keys() | acc_by_body.keys()):
        cur_occ = sorted(cur_by_body.get(body_hash, []), key=lambda m: m["fingerprint"])
        acc_occ = sorted(acc_by_body.get(body_hash, []), key=lambda m: m["fingerprint"])
        moved_count = min(len(cur_occ), len(acc_occ))
        moved.extend(
            {"body_hash": body_hash, "previous": _member_summary(prev), "current": _member_summary(curr)}
            for prev, curr in zip(acc_occ[:moved_count], cur_occ[:moved_count], strict=True)
        )
        added.extend(_member_summary(m) for m in cur_occ[moved_count:])
        removed.extend(_member_summary(m) for m in acc_occ[moved_count:])
    return {
        "unchanged_members": unchanged,
        "moved_members": moved,
        "added_members": added,
        "removed_members": removed,
    }


def _cluster_lineage(current: dict[str, Any] | None, accepted: dict[str, Any] | None) -> dict[str, Any]:
    ref = current or accepted
    if ref is None:
        raise ValueError("Lineage requires a current or accepted cluster")
    cur_ck = _candidate_key(current) if current is not None else None
    acc_ck = _candidate_key(accepted) if accepted is not None else None
    cur_rk = _review_key(current) if current is not None else None
    acc_rk = _review_key(accepted) if accepted is not None else None
    return {
        "kind": ref["kind"],
        "candidate_key": cur_ck or acc_ck,
        "previous_candidate_key": acc_ck,
        "review_key": cur_rk or acc_rk,
        "previous_review_key": acc_rk,
        "current_cluster": _lineage_cluster_summary(current) if current is not None else None,
        "accepted_cluster": _lineage_cluster_summary(accepted) if accepted is not None else None,
        **_member_lineage(current, accepted),
    }


def _merge_lineages(lineages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    identity_keys = (
        "candidate_key",
        "previous_candidate_key",
        "review_key",
        "previous_review_key",
        "unchanged_members",
        "moved_members",
        "added_members",
        "removed_members",
    )
    for lineage in lineages:
        member_id = json.dumps(
            {k: lineage[k] for k in identity_keys},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        merged = grouped.setdefault(
            member_id,
            {
                "kind": lineage["kind"],
                **{k: lineage[k] for k in identity_keys},
                "current_clusters": {},
                "accepted_clusters": {},
            },
        )
        if lineage["current_cluster"] is not None:
            cc = lineage["current_cluster"]
            merged["current_clusters"][(cc["tier"], cc["fingerprint"])] = cc
        if lineage["accepted_cluster"] is not None:
            ac = lineage["accepted_cluster"]
            merged["accepted_clusters"][(ac["tier"], ac["fingerprint"])] = ac

    return [
        {
            **{k: v for k, v in grouped[mid].items() if k not in {"current_clusters", "accepted_clusters"}},
            "current_clusters": [grouped[mid]["current_clusters"][k] for k in sorted(grouped[mid]["current_clusters"])],
            "accepted_clusters": [
                grouped[mid]["accepted_clusters"][k] for k in sorted(grouped[mid]["accepted_clusters"])
            ],
        }
        for mid in sorted(grouped)
    ]


def _match_clusters(current: dict[str, Any], accepted: dict[str, Any]) -> _ClusterMatches:
    acc_by_key = {(c["kind"], c["tier"], c["fingerprint"]): c for c in accepted["clusters"]}
    matched_acc: set[tuple[str, str, str]] = set()
    matched: list[tuple[dict[str, Any], dict[str, Any]]] = []
    unmatched_cur: list[dict[str, Any]] = []

    for cluster in current["clusters"]:
        key = (cluster["kind"], cluster["tier"], cluster["fingerprint"])
        baseline = acc_by_key.get(key)
        if baseline is None:
            unmatched_cur.append(cluster)
        else:
            matched_acc.add(key)
            matched.append((cluster, baseline))

    unmatched_acc = [c for key, c in acc_by_key.items() if key not in matched_acc]
    claimed_acc: set[tuple[str, str, str]] = set()
    ambiguous: list[tuple[dict[str, Any], tuple[dict[str, Any], ...]]] = []
    current_only: list[dict[str, Any]] = []

    for cluster in unmatched_cur:
        cur_fps = {m["fingerprint"] for m in cluster["members"]}
        cur_bodies = {m["body_hash"] for m in cluster["members"]}
        overlaps = [
            cand
            for cand in unmatched_acc
            if (cand["kind"], cand["tier"], cand["fingerprint"]) not in claimed_acc
            and (cand["kind"], cand["tier"]) == (cluster["kind"], cluster["tier"])
            and (
                bool(cur_fps & {m["fingerprint"] for m in cand["members"]})
                or bool(cur_bodies & {m["body_hash"] for m in cand["members"]})
            )
        ]
        if not overlaps:
            current_only.append(cluster)
        elif len(overlaps) > 1:
            ambiguous.append((cluster, tuple(overlaps)))
            claimed_acc.update((c["kind"], c["tier"], c["fingerprint"]) for c in overlaps)
        else:
            baseline = overlaps[0]
            claimed_acc.add((baseline["kind"], baseline["tier"], baseline["fingerprint"]))
            matched.append((cluster, baseline))

    accepted_only = tuple(
        c for c in unmatched_acc if (c["kind"], c["tier"], c["fingerprint"]) not in claimed_acc
    )
    return _ClusterMatches(
        matched=tuple(matched),
        ambiguous=tuple(ambiguous),
        current_only=tuple(current_only),
        accepted_only=accepted_only,
    )


def _compare(current: dict[str, Any], accepted: dict[str, Any]) -> list[dict[str, Any]]:
    if current["profile_fingerprint"] != accepted["profile_fingerprint"]:
        return [
            {
                "code": "stale_profile",
                "current_profile": current["profile_fingerprint"],
                "accepted_profile": accepted["profile_fingerprint"],
            }
        ]

    findings: list[dict[str, Any]] = []
    matches = _match_clusters(current, accepted)
    for cluster, baseline in matches.matched:
        cur_members = {m["fingerprint"] for m in cluster["members"]}
        base_members = {m["fingerprint"] for m in baseline["members"]}
        added = sorted(cur_members - base_members)
        removed = sorted(base_members - cur_members)
        if not added and not removed:
            continue
        lineage = _cluster_lineage(cluster, baseline)
        if cluster["fingerprint"] != baseline["fingerprint"]:
            findings.append(
                {
                    "code": "new_occurrence",
                    "cluster": _cluster_summary(cluster),
                    "previous_fingerprint": baseline["fingerprint"],
                    "added_occurrences": added,
                    "removed_occurrences": removed,
                    "lineage": lineage,
                }
            )
            continue
        if added:
            findings.append(
                {
                    "code": "new_occurrence",
                    "cluster": _cluster_summary(cluster),
                    "added_occurrences": added,
                    "lineage": lineage,
                }
            )
        if removed:
            findings.append(
                {
                    "code": "stale_baseline",
                    "cluster": _cluster_summary(baseline),
                    "removed_occurrences": removed,
                    "lineage": lineage,
                }
            )

    for cluster, overlaps in matches.ambiguous:
        findings.append(
            {
                "code": "ambiguous_cluster_change",
                "cluster": _cluster_summary(cluster),
                "accepted_fingerprints": sorted(c["fingerprint"] for c in overlaps),
                "lineage_candidates": [_cluster_lineage(cluster, c) for c in overlaps],
            }
        )
    for cluster in matches.current_only:
        findings.append(
            {"code": "new_cluster", "cluster": _cluster_summary(cluster), "lineage": _cluster_lineage(cluster, None)}
        )
    for cluster in matches.accepted_only:
        findings.append(
            {"code": "stale_baseline", "cluster": _cluster_summary(cluster), "lineage": _cluster_lineage(None, cluster)}
        )
    return findings


def _review_candidates_from_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for finding in findings:
        lineages: list[dict[str, Any]] = []
        if isinstance(finding.get("lineage"), dict):
            lineages.append(finding["lineage"])
        if isinstance(finding.get("lineage_candidates"), list):
            lineages.extend(finding["lineage_candidates"])
        for lineage in lineages:
            ck = cast(str, lineage["candidate_key"])
            cand = grouped.setdefault(
                ck,
                {
                    "candidate_key": ck,
                    "review_key": lineage["review_key"],
                    "kind": lineage["kind"],
                    "tiers": set(),
                    "current_fingerprints": set(),
                    "accepted_fingerprints": set(),
                    "finding_codes": set(),
                    "lineages": [],
                },
            )
            if lineage["current_cluster"] is not None:
                cand["tiers"].add(lineage["current_cluster"]["tier"])
                cand["current_fingerprints"].add(lineage["current_cluster"]["fingerprint"])
            if lineage["accepted_cluster"] is not None:
                cand["tiers"].add(lineage["accepted_cluster"]["tier"])
                cand["accepted_fingerprints"].add(lineage["accepted_cluster"]["fingerprint"])
            cand["finding_codes"].add(finding["code"])
            cand["lineages"].append(lineage)

    return [
        {
            "candidate_key": grouped[ck]["candidate_key"],
            "review_key": grouped[ck]["review_key"],
            "kind": grouped[ck]["kind"],
            "tiers": sorted(grouped[ck]["tiers"]),
            "current_fingerprints": sorted(grouped[ck]["current_fingerprints"]),
            "accepted_fingerprints": sorted(grouped[ck]["accepted_fingerprints"]),
            "finding_codes": sorted(grouped[ck]["finding_codes"]),
            "lineages": _merge_lineages(grouped[ck]["lineages"]),
        }
        for ck in sorted(grouped)
    ]


def _comparison_evidence(
    current: dict[str, Any],
    accepted: dict[str, Any],
    *,
    native_commands: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], bytes, int]:
    findings = _compare(current, accepted)
    review_candidates = _review_candidates_from_findings(findings)
    bounded_findings = [
        {k: v for k, v in f.items() if k not in {"lineage", "lineage_candidates"}} for f in findings
    ]
    result = _bounded_result("green" if not findings else "blocked", bounded_findings, current["profile_fingerprint"])
    result["review_candidate_count"] = len(review_candidates)
    result["review_candidates_truncated"] = len(review_candidates) > MAX_FINDINGS
    result["review_candidates"] = review_candidates[:MAX_FINDINGS]
    _attach_source_metadata(result, current)
    if native_commands is not None:
        result["native_commands"] = native_commands
    _truncate_list_to_budget(result, "review_candidates", "review_candidates_truncated")
    _truncate_list_to_budget(result, "findings", "findings_truncated")
    return result, _encode_result(result), 0 if not findings else 1


# ---------------------------------------------------------------------------
# Atomic I/O, exclusive local locking, and unified path/profile isolation
# ---------------------------------------------------------------------------


def _write_atomic_at(directory_fd: int, name: str, content: bytes) -> None:
    tmp_name = f".{name}.{secrets.token_hex(12)}"
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        0o600,
        dir_fd=directory_fd,
    )
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(tmp_name, dir_fd=directory_fd)


def _is_locked_local_path(path: Path, active_lock: _LocalLock) -> bool:
    return path.parent.resolve(strict=False) == active_lock.local_root


def _write_atomic(path: Path, content: bytes, *, mode: int = 0o600) -> None:
    active_lock = _ACTIVE_LOCAL_LOCK.get()
    if active_lock is not None and _is_locked_local_path(path, active_lock):
        _write_atomic_at(active_lock.directory_fd, path.name, content)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        tmp_path.replace(path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _append_private_file(path: Path, content: bytes) -> None:
    active_lock = _ACTIVE_LOCAL_LOCK.get()
    if active_lock is not None and _is_locked_local_path(path, active_lock):
        fd = os.open(
            path.name,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
            dir_fd=active_lock.directory_fd,
        )
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ContractError("The local Slopo log must be a regular file", code="unsafe_output_path")
            with os.fdopen(fd, "ab") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            with suppress(OSError):
                os.close(fd)
            raise
        return
    with path.open("ab") as stream:
        stream.write(content)


def _paths_alias(left: Path, right: Path) -> bool:
    if left.resolve(strict=False) == right.resolve(strict=False):
        return True
    try:
        return left.exists() and right.exists() and os.path.samefile(left, right)
    except OSError:
        return False


def _uses_symlink_below_repository(path: Path, repository_root: Path) -> bool:
    root = repository_root.resolve()
    current = path
    for _ in range(len(path.parts) + 1):
        if current.resolve(strict=False) == root:
            return False
        if current.is_symlink():
            return True
        if current.parent == current:
            return False
        current = current.parent
    return False


def _same_open_path(directory_fd: int, name: str, descriptor: int) -> bool:
    opened = os.fstat(descriptor)
    try:
        current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return (opened.st_dev, opened.st_ino) == (current.st_dev, current.st_ino)


@contextmanager
def _exclusive_local_lock(repository_root: Path) -> Generator[_LocalLock]:
    root = repository_root.resolve()
    slopo_root = root / ".slopo"
    if slopo_root.is_symlink() or not slopo_root.is_dir():
        raise ContractError(
            "The .slopo directory must be a regular directory inside the analyzed repository",
            code="unsafe_lock_path",
        )
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        slopo_fd = os.open(slopo_root, dir_flags)
    except OSError as error:
        raise ContractError("Could not safely open the .slopo directory", code="unsafe_lock_path") from error
    local_fd: int | None = None
    lock_fd: int | None = None
    token = None
    try:
        with suppress(FileExistsError):
            os.mkdir("local", 0o700, dir_fd=slopo_fd)
        try:
            local_fd = os.open("local", dir_flags, dir_fd=slopo_fd)
        except OSError as error:
            raise ContractError("Could not safely open the .slopo/local directory", code="unsafe_lock_path") from error
        local_stat = os.fstat(local_fd)
        if not stat.S_ISDIR(local_stat.st_mode) or not _same_open_path(slopo_fd, "local", local_fd):
            raise ContractError(
                "The .slopo/local directory was replaced while preparing the lock", code="unsafe_lock_path"
            )
        os.fchmod(local_fd, 0o700)
        lock_name = f"{_profile_name()}.lock"
        try:
            lock_fd = os.open(lock_name, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=local_fd)
        except OSError as error:
            if error.errno in {errno.ELOOP, errno.EMLINK}:
                raise ContractError(
                    "The .slopo/local lock file was replaced with a symbolic link", code="unsafe_lock_path"
                ) from error
            raise ContractError("Could not safely open the lock file", code="unsafe_lock_path") from error
        lock_stat = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(lock_stat.st_mode)
            or lock_stat.st_nlink != 1
            or not _same_open_path(local_fd, lock_name, lock_fd)
        ):
            raise ContractError("The .slopo/local lock file is not a unique regular file", code="unsafe_lock_path")
        os.fchmod(lock_fd, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ContractError("Another process is already modifying local Slopo artifacts", code="ratchet_busy") from error
        active_lock = _LocalLock(
            repository_root=root,
            local_root=(slopo_root / "local").resolve(strict=False),
            directory_fd=local_fd,
            lock_fd=lock_fd,
            lock_device=lock_stat.st_dev,
            lock_inode=lock_stat.st_ino,
        )
        token = _ACTIVE_LOCAL_LOCK.set(active_lock)
        yield active_lock
        if not _same_open_path(local_fd, lock_name, lock_fd):
            raise ContractError("The .slopo/local lock file was replaced during execution", code="unsafe_lock_path")
    finally:
        if token is not None:
            _ACTIVE_LOCAL_LOCK.reset(token)
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        if local_fd is not None:
            os.close(local_fd)
        os.close(slopo_fd)


def _assert_active_local_root() -> None:
    active_lock = _ACTIVE_LOCAL_LOCK.get()
    if active_lock is None:
        return
    opened = os.fstat(active_lock.directory_fd)
    try:
        current = os.stat(active_lock.local_root, follow_symlinks=False)
    except FileNotFoundError as error:
        raise ContractError("The .slopo/local directory disappeared during execution", code="unsafe_lock_path") from error
    if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
        raise ContractError("The .slopo/local directory was replaced during execution", code="unsafe_lock_path")


def _resolved_local_root(repository_root: Path) -> Path:
    root = repository_root.resolve()
    slopo_root = root / ".slopo"
    if slopo_root.is_symlink() or not slopo_root.is_dir():
        raise ContractError(
            "The .slopo directory must be a regular directory inside the analyzed repository",
            code="unsafe_output_path",
        )
    local_root = slopo_root / "local"
    if local_root.is_symlink() or (local_root.exists() and not local_root.is_dir()):
        raise ContractError(
            "The .slopo/local directory must be a regular directory without symbolic links",
            code="unsafe_output_path",
        )
    return local_root.resolve(strict=False)


def _versioned_input_paths(repository_root: Path) -> dict[str, Path]:
    if not (repository_root / ".git").exists():
        return {}
    raw = _run_process_bytes(["git", "-C", str(repository_root), "ls-files", "-z"], max_output_bytes=MAX_ARTIFACT_BYTES)
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ContractError("Git returned an invalid list of tracked files") from error
    relative_paths = [p for p in decoded.split("\0") if p]
    if len(relative_paths) > MAX_SOURCE_SCOPE_PATHS:
        raise ContractError("The tracked-file list exceeds the pinned limit")
    return {
        f"tracked input {i}": repository_root / _require_path(p, "tracked Git path")
        for i, p in enumerate(relative_paths)
    }


def _canonical_ratchet_inputs(repository_root: Path) -> dict[str, Path]:
    slopo_root = repository_root / ".slopo"
    profile = _profile_name()
    return {
        "pinned toolchain descriptor": slopo_root / f"{profile}-toolchain.json",
        "pinned main profile": slopo_root / f"{profile}.yaml",
        "pinned loose profile": slopo_root / f"{profile}-loose.yaml",
        "native ignore list": slopo_root / f"{profile}.ignore.txt",
    }


def _discovered_profiles(repository_root: Path) -> list[str]:
    slopo_root = repository_root.resolve() / ".slopo"
    profiles: set[str] = {_profile_name()}
    if not slopo_root.is_dir():
        return sorted(profiles)
    for entry in slopo_root.iterdir():
        if entry.is_symlink() or not entry.is_file():
            continue
        for suffix in ("-toolchain.json", "-loose.yaml", ".yaml", ".accepted.json", ".ignore.txt"):
            discovered = _profile_from_path(entry, suffix)
            if discovered is not None:
                profiles.add(discovered)
                break
    return sorted(profiles)


def _protected_local_artifacts(
    repository_root: Path,
    profile_artifacts: dict[str, Path] | None,
) -> dict[str, Path]:
    local_root = _resolved_local_root(repository_root)
    slopo_root = repository_root.resolve() / ".slopo"
    profile = _profile_name()
    databases = {local_root / f"{profile}.db"}
    reports = {local_root / f"{profile}-report", local_root / f"{profile}-report-loose"}
    protected = {
        "local manifest": local_root / f"{profile}-current.json",
        "local evidence": local_root / f"{profile}-evidence.json",
        "local reviewed proposal": local_root / f"{profile}-reviewed-proposal.json",
        "Slopo log": local_root / f"{profile}-slopo.log",
        "Slopo agent log": local_root / f"{profile}-agent.log",
        "lock file": local_root / f"{profile}.lock",
    }
    if profile_artifacts is not None:
        databases.add(profile_artifacts["database"])
        reports.update({profile_artifacts["main_report"], profile_artifacts["loose_report"]})
        if "agent_log_file" in profile_artifacts:
            protected["Slopo configured agent log"] = profile_artifacts["agent_log_file"]

    for other in _discovered_profiles(repository_root):
        if other == profile:
            continue
        databases.add(local_root / f"{other}.db")
        reports.update({local_root / f"{other}-report", local_root / f"{other}-report-loose"})
        protected.update(
            {
                f"other profile {other} local manifest": local_root / f"{other}-current.json",
                f"other profile {other} local evidence": local_root / f"{other}-evidence.json",
                f"other profile {other} reviewed proposal": local_root / f"{other}-reviewed-proposal.json",
                f"other profile {other} Slopo log": local_root / f"{other}-slopo.log",
                f"other profile {other} agent log": local_root / f"{other}-agent.log",
                f"other profile {other} lock file": local_root / f"{other}.lock",
            }
        )
        for cfg_name in (f"{other}.yaml", f"{other}-loose.yaml"):
            cfg_path = slopo_root / cfg_name
            if not cfg_path.is_file() or cfg_path.is_symlink():
                continue
            with suppress(ContractError):
                cfg = _load_yaml_config(cfg_path, f"profile {other} config")
                if isinstance(cfg.get("db_file"), str):
                    databases.add(_resolved_repository_path(repository_root, cfg["db_file"], "db_file"))
                if isinstance(cfg.get("report_dir"), str):
                    reports.add(_resolved_repository_path(repository_root, cfg["report_dir"], "report_dir"))
                if isinstance(cfg.get("agent_log_file"), str):
                    protected[f"other profile {other} configured agent log"] = _resolved_repository_path(
                        repository_root, cfg["agent_log_file"], "agent_log_file"
                    )

    for i, db in enumerate(sorted(databases)):
        protected.update(
            {
                f"Slopo DB {i}": db,
                f"Slopo DB journal {i}": db.with_name(f"{db.name}-journal"),
                f"Slopo DB shared memory {i}": db.with_name(f"{db.name}-shm"),
                f"Slopo DB WAL {i}": db.with_name(f"{db.name}-wal"),
                f"index cache marker {i}": db.with_name(f"{db.name}.cache.json"),
            }
        )
    for i, report in enumerate(sorted(reports)):
        protected[f"Slopo report {i}"] = report
    return protected


def _configured_profile_artifacts(repository_root: Path) -> dict[str, Path] | None:
    inputs = _canonical_ratchet_inputs(repository_root)
    main_cfg, loose_cfg = inputs["pinned main profile"], inputs["pinned loose profile"]
    if not main_cfg.is_file() or not loose_cfg.is_file():
        return None
    return _profile_artifacts(repository_root, main_cfg, loose_cfg)


def _inferred_repository_root_for_artifact(*paths: Path) -> Path | None:
    for raw in paths:
        expanded = Path(os.path.abspath(raw.expanduser()))
        for ancestor in expanded.parents:
            if ancestor.name == ".slopo" and ancestor.is_dir():
                return ancestor.parent.resolve()
    return None


def _reject_protected_collisions(
    path: Path,
    *,
    label: str,
    protected: dict[str, Path | None],
    allowed_roles: set[str],
    repository_root: Path | None = None,
    forbid_slopo_metadata_dir: bool = False,
) -> None:
    resolved = path.resolve(strict=False)
    if repository_root is not None:
        resolved_root = repository_root.resolve()
        if resolved.is_relative_to(resolved_root) and _uses_symlink_below_repository(path, resolved_root):
            raise ContractError(
                f"{label} must not traverse a symbolic directory inside the repository",
                code="unsafe_output_path",
            )
        if forbid_slopo_metadata_dir and (resolved_root / ".slopo").is_dir():
            resolved_slopo = (resolved_root / ".slopo").resolve(strict=False)
            local_root = _resolved_local_root(resolved_root)
            if resolved.is_relative_to(resolved_slopo):
                if not resolved.is_relative_to(local_root):
                    raise ContractError(f"{label} must not match versioned .slopo metadata", code="output_path_collision")
                if resolved.parent != local_root:
                    raise ContractError(
                        f"{label} must not write inside a .slopo/local subdirectory", code="output_path_collision"
                    )
    for protected_label, protected_path in protected.items():
        if protected_label in allowed_roles or protected_path is None:
            continue
        if _paths_alias(path, protected_path):
            raise ContractError(
                f"{label} must not match protected path {protected_label}", code="output_path_collision"
            )
        if protected_label.startswith("Slopo report ") and resolved.is_relative_to(
            protected_path.resolve(strict=False)
        ):
            raise ContractError(
                f"{label} must not write inside protected path {protected_label}", code="output_path_collision"
            )


def _guard_artifact_paths(
    repository_root: Path,
    *,
    local_paths: dict[str, tuple[Path, str]],
    protected_paths: dict[str, Path | None],
    allowed_artifact_roles: dict[str, set[str]],
    profile_artifacts: dict[str, Path] | None = None,
    registry_output: Path | None = None,
) -> dict[str, Path]:
    local_root = _resolved_local_root(repository_root)
    validated: dict[str, Path] = {}
    for label, (raw_path, access) in local_paths.items():
        if access not in {"input", "output"}:
            raise ContractError(f"Unknown local path role: {label}")
        expanded = Path(os.path.abspath(raw_path.expanduser()))
        resolved = expanded.resolve(strict=False)
        code = "unsafe_input_path" if access == "input" else "unsafe_output_path"
        if resolved.parent != local_root or resolved.name in {"", ".", ".."}:
            raise ContractError(f"{label} must be a separate file directly inside .slopo/local", code=code)
        if expanded.is_symlink() or _uses_symlink_below_repository(expanded, repository_root):
            raise ContractError(f"{label} must not traverse a symbolic link", code=code)
        validated[label] = resolved

    protected = {**_protected_local_artifacts(repository_root, profile_artifacts), **protected_paths}
    items = list(validated.items())
    for i, (left_label, left_path) in enumerate(items):
        for right_label, right_path in items[i + 1 :]:
            if _paths_alias(left_path, right_path):
                raise ContractError(f"{left_label} and {right_label} must be different files", code="output_path_collision")
        _reject_protected_collisions(
            left_path,
            label=left_label,
            protected=protected,
            allowed_roles=allowed_artifact_roles.get(left_label, set()),
        )

    if registry_output is not None:
        expanded_reg = Path(os.path.abspath(registry_output.expanduser()))
        profile = _profile_name()
        canonical_reg = repository_root.resolve() / ".slopo" / f"{profile}.accepted.json"
        if (
            expanded_reg.resolve(strict=False) != canonical_reg
            or expanded_reg.is_symlink()
            or _uses_symlink_below_repository(expanded_reg, repository_root)
        ):
            raise ContractError(
                f"update-baseline may modify only .slopo/{profile}.accepted.json", code="unsafe_output_path"
            )
        if expanded_reg.exists():
            st = expanded_reg.stat(follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ContractError("The versioned registry must be a separate regular file", code="unsafe_output_path")
        if any(_paths_alias(canonical_reg, lp) for lp in validated.values()):
            raise ContractError("The versioned registry must not match a local input", code="output_path_collision")
        validated["registry"] = canonical_reg
    return validated


def _validate_standalone_output(
    output: Path,
    *,
    label: str,
    repository_root: Path | None,
    allowed_roles: set[str],
    direct_inputs: dict[str, Path],
) -> Path:
    expanded = Path(os.path.abspath(output.expanduser()))
    if expanded.is_symlink():
        raise ContractError(f"{label} must not be a symbolic link", code="unsafe_output_path")
    for input_label, input_path in direct_inputs.items():
        if _paths_alias(expanded, input_path):
            raise ContractError(f"{label} must not match {input_label}", code="output_path_collision")
    if repository_root is not None and (repository_root.resolve() / ".slopo").is_dir():
        root = repository_root.resolve()
        protected = {
            **_protected_local_artifacts(root, _configured_profile_artifacts(root)),
            **_canonical_ratchet_inputs(root),
            **_versioned_input_paths(root),
        }
        _reject_protected_collisions(
            expanded,
            label=label,
            protected=protected,
            allowed_roles=allowed_roles,
            repository_root=root,
            forbid_slopo_metadata_dir=True,
        )
    return expanded


def _validate_scan_outputs(args: argparse.Namespace, *, include_registry: bool, trust_evidence: bool = True) -> Path:
    repository_root = cast(Path, args.toolchain).resolve().parent.parent
    protected: dict[str, Path | None] = {
        "--toolchain": args.toolchain,
        "--main-config": args.main_config,
        "--loose-config": args.loose_config,
        **_canonical_ratchet_inputs(repository_root),
        **_versioned_input_paths(repository_root),
    }
    if include_registry:
        protected["registry"] = args.registry
    artifacts = _profile_artifacts(repository_root, args.main_config, args.loose_config)
    validated = _guard_artifact_paths(
        repository_root,
        local_paths={"manifest": (args.manifest, "output"), "evidence": (args.evidence, "output")},
        protected_paths=protected,
        allowed_artifact_roles={"manifest": {"local manifest"}, "evidence": {"local evidence"}},
        profile_artifacts=artifacts,
    )
    args.manifest = validated["manifest"]
    args.evidence = validated["evidence"]
    if trust_evidence:
        args._trusted_evidence = True
    return repository_root


def _validate_proposal_output(args: argparse.Namespace) -> Path:
    repository_root = cast(Path, args.repository_root).resolve()
    validated = _guard_artifact_paths(
        repository_root,
        local_paths={"manifest": (args.manifest, "input"), "proposal output": (args.output, "output")},
        protected_paths={
            "manifest input": args.manifest,
            "registry": args.registry,
            **_canonical_ratchet_inputs(repository_root),
            **_versioned_input_paths(repository_root),
        },
        allowed_artifact_roles={
            "manifest": {"local manifest", "manifest input"},
            "proposal output": {"local reviewed proposal"},
        },
        profile_artifacts=_configured_profile_artifacts(repository_root),
    )
    args.repository_root = repository_root
    args.manifest = validated["manifest"]
    args.output = validated["proposal output"]
    return repository_root


def _validate_update_paths(args: argparse.Namespace) -> Path:
    repository_root = cast(Path, args.repository_root).resolve()
    validated = _guard_artifact_paths(
        repository_root,
        local_paths={"manifest": (args.manifest, "input"), "proposal": (args.proposal, "input")},
        protected_paths={**_canonical_ratchet_inputs(repository_root), **_versioned_input_paths(repository_root)},
        allowed_artifact_roles={"manifest": {"local manifest"}, "proposal": {"local reviewed proposal"}},
        profile_artifacts=_configured_profile_artifacts(repository_root),
        registry_output=args.registry,
    )
    args.repository_root = repository_root
    args.manifest = validated["manifest"]
    args.proposal = validated["proposal"]
    args.registry = validated["registry"]
    return repository_root


def _secure_local_artifacts(local_root: Path) -> None:
    local_root.mkdir(parents=True, exist_ok=True)
    if local_root.is_symlink():
        raise ContractError(".slopo/local must not be a symbolic link")
    for path in [local_root, *local_root.rglob("*")]:
        if path.is_symlink():
            raise ContractError(f"Local Slopo file must not be a symbolic link: {path}")
        if path.is_dir():
            path.chmod(0o700)
        elif path.is_file():
            path.chmod(0o600)


# ---------------------------------------------------------------------------
# Proposal / baseline update / check commands
# ---------------------------------------------------------------------------


def _run_check(args: argparse.Namespace) -> int:
    if args.evidence is not None:
        repo_root = _inferred_repository_root_for_artifact(args.evidence, args.registry, args.manifest)
        args.evidence = _validate_standalone_output(
            args.evidence,
            label="The check evidence file",
            repository_root=repo_root,
            allowed_roles={"local evidence"},
            direct_inputs={"manifest": args.manifest, "registry": args.registry},
        )
    current = _normalize_document(_load_json(args.manifest, "manifest"), accepted=False, label="manifest")
    accepted = _normalize_document(_load_json(args.registry, "registry"), accepted=True, label="registry")
    _result, content, return_code = _comparison_evidence(current, accepted)
    if args.evidence is not None:
        _write_atomic(args.evidence, content)
    sys.stdout.buffer.write(content)
    return return_code


def _canonical_registry(raw: dict[str, Any], normalized: dict[str, Any]) -> dict[str, Any]:
    meta = {
        (c["kind"], c["tier"], c["fingerprint"]): {
            "classification": c["classification"],
            "reason": c["reason"],
            "owner": c["owner"],
        }
        for c in raw["accepted_clusters"]
    }
    clusters = [
        {**c, **meta[(c["kind"], c["tier"], c["fingerprint"])]}
        for c in sorted(normalized["clusters"], key=lambda item: (item["kind"], item["tier"], item["fingerprint"]))
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "profile_fingerprint": normalized["profile_fingerprint"],
        **_required_source_metadata(raw, "proposal"),
        "accepted_clusters": clusters,
    }


def _materialize_reviewed_proposal(raw: dict[str, Any]) -> dict[str, Any]:
    raw_candidates = raw.get("review_candidates")
    if raw_candidates is None:
        return raw
    if not isinstance(raw_candidates, list):
        raise ContractError("proposal.review_candidates must be an array")
    raw_clusters = raw.get("accepted_clusters")
    if not isinstance(raw_clusters, list):
        raise ContractError("proposal.accepted_clusters must be an array")

    normalized_clusters: list[dict[str, Any]] = []
    for i, rc in enumerate(raw_clusters):
        if not isinstance(rc, dict):
            raise ContractError(f"proposal.accepted_clusters[{i}] must be a JSON object")
        structural = {
            **rc,
            "classification": "low-signal",
            "reason": "This internal decision validates only the structure of the local proposal.",
            "owner": "ratchet/structure",
        }
        norm = _normalize_cluster(structural, f"proposal.accepted_clusters[{i}]", accepted=True)
        if rc.get("candidate_key") != _candidate_key(norm):
            raise ContractError(f"proposal.accepted_clusters[{i}].candidate_key does not match the member composition")
        if rc.get("review_key") != _review_key(norm):
            raise ContractError(f"proposal.accepted_clusters[{i}].review_key does not match the cluster shape")
        normalized_clusters.append(norm)

    by_candidate: dict[str, list[dict[str, Any]]] = {}
    for c in normalized_clusters:
        by_candidate.setdefault(_candidate_key(c), []).append(c)

    review_meta: dict[str, dict[str, str]] = {}
    for i, cand in enumerate(raw_candidates):
        label = f"proposal.review_candidates[{i}]"
        if not isinstance(cand, dict):
            raise ContractError(f"{label} must be a JSON object")
        ck = _require_sha256(cand.get("candidate_key"), f"{label}.candidate_key", prefixed=True)
        if ck in review_meta:
            raise ContractError("proposal.review_candidates contains a duplicate candidate_key")
        clusters = by_candidate.get(ck)
        if clusters is None:
            raise ContractError(f"{label}.candidate_key does not reference a proposal cluster")
        expected_rks = {_review_key(c) for c in clusters}
        if len(expected_rks) != 1 or cand.get("review_key") not in expected_rks:
            raise ContractError(f"{label}.review_key does not match the cluster shapes")
        if cand.get("kind") != clusters[0]["kind"]:
            raise ContractError(f"{label}.kind does not match the clusters")
        if cand.get("tiers") != sorted(c["tier"] for c in clusters):
            raise ContractError(f"{label}.tiers does not match the tier-specific records")
        if cand.get("cluster_fingerprints") != sorted(c["fingerprint"] for c in clusters):
            raise ContractError(f"{label}.cluster_fingerprints does not match the clusters")
        review_meta[ck] = _validated_review_metadata(cand, label)

    if set(review_meta) != set(by_candidate):
        raise ContractError("proposal.review_candidates must cover each member composition exactly once")

    materialized = [
        {**rc, **review_meta[_candidate_key(norm)]}
        for rc, norm in zip(raw_clusters, normalized_clusters, strict=True)
    ]
    return {**raw, "accepted_clusters": materialized}


def _run_update_baseline(args: argparse.Namespace) -> int:
    _validate_update_paths(args)
    if args.proposal.resolve() == args.registry.resolve():
        raise ContractError("The proposal and registry must be different files")
    current_raw = _load_json(args.manifest, "manifest")
    current = _normalize_document(current_raw, accepted=False, label="manifest")
    manifest_source = _required_source_metadata(current_raw, "manifest")
    materialized = _materialize_reviewed_proposal(_load_json(args.proposal, "proposal"))
    proposal = _normalize_document(materialized, accepted=True, label="proposal")
    proposal_source = _required_source_metadata(materialized, "proposal")
    if manifest_source["source_scope_paths"] != proposal_source["source_scope_paths"]:
        raise ContractError(
            "The source scope changed between proposal generation and manual review", code="source_identity_changed"
        )
    current_source = _source_metadata(args.repository_root, manifest_source["source_scope_paths"])
    if _source_identity(manifest_source) != _source_identity(proposal_source) or _source_identity(
        manifest_source
    ) != _source_identity(current_source):
        raise ContractError(
            "The source tree changed after proposal generation or manual review", code="source_identity_changed"
        )
    pinned_scope_paths, pinned_profile_fp = _pinned_update_scope_paths(args.repository_root)
    if current["profile_fingerprint"] != pinned_profile_fp:
        raise ContractError(
            "The manifest profile differs from the current pinned profile", code="profile_config_mismatch"
        )
    if manifest_source["source_scope_paths"] != sorted(pinned_scope_paths):
        raise ContractError("The pinned source scope changed after proposal generation", code="source_identity_changed")
    if _require_sha256(args.confirm_profile, "--confirm-profile", prefixed=True) != current["profile_fingerprint"]:
        raise ContractError("--confirm-profile does not match the current manifest")
    findings = _compare(current, proposal)
    if findings:
        sys.stdout.buffer.write(_encode_result(_bounded_result("blocked", findings, current["profile_fingerprint"])))
        return 1
    canonical = _canonical_registry(materialized, proposal)
    registry_content = (json.dumps(canonical, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    if len(registry_content) > MAX_ARTIFACT_BYTES:
        raise ContractError("The reviewed registry exceeds the 4 MiB limit")
    _write_atomic(args.registry, registry_content, mode=0o644)
    result = _bounded_result("updated", [], current["profile_fingerprint"])
    _attach_source_metadata(result, current_source)
    sys.stdout.buffer.write(_encode_result(result))
    return 0


def _accepted_review_metadata(
    registry_raw: dict[str, Any],
    registry: dict[str, Any],
) -> dict[tuple[str, str, str], dict[str, str]]:
    normalized_keys = {(c["kind"], c["tier"], c["fingerprint"]) for c in registry["clusters"]}
    result: dict[tuple[str, str, str], dict[str, str]] = {}
    for rc in registry_raw["accepted_clusters"]:
        key = (rc["kind"], rc["tier"], rc["fingerprint"])
        if key not in normalized_keys:
            raise ContractError("registry contains an inconsistent tier-specific record")
        result[key] = {"classification": rc["classification"], "reason": rc["reason"], "owner": rc["owner"]}
    return result


def _preserved_group_review(reviews: list[dict[str, str]]) -> dict[str, str] | None:
    if not reviews:
        return None
    decisions = {(r["classification"], r["owner"]) for r in reviews}
    if len(decisions) != 1:
        return None
    selected = min(reviews, key=lambda r: (0 if r["tier"] == "main" else 1, r["tier"], r["fingerprint"]))
    classification, owner = next(iter(decisions))
    return {"classification": classification, "reason": selected["reason"], "owner": owner}


def _proposal_review_projection(
    current: dict[str, Any],
    accepted: dict[str, Any] | None,
    accepted_metadata: dict[tuple[str, str, str], dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if accepted is None or current["profile_fingerprint"] != accepted["profile_fingerprint"]:
        matches = _ClusterMatches(
            matched=(),
            ambiguous=(),
            current_only=tuple(current["clusters"]),
            accepted_only=tuple(accepted["clusters"]) if accepted is not None else (),
        )
    else:
        matches = _match_clusters(current, accepted)

    matched_by_id = {id(c): b for c, b in matches.matched}
    ambiguous_by_id = {id(c): bs for c, bs in matches.ambiguous}
    grouped: dict[str, dict[str, Any]] = {}

    for cluster in current["clusters"]:
        ck = _candidate_key(cluster)
        cand = grouped.setdefault(
            ck,
            {
                "candidate_key": ck,
                "review_key": _review_key(cluster),
                "kind": cluster["kind"],
                "tiers": set(),
                "cluster_fingerprints": set(),
                "lineages": [],
                "previous_reviews": {},
                "preserved_reviews": [],
                "requires_review": False,
            },
        )
        cand["tiers"].add(cluster["tier"])
        cand["cluster_fingerprints"].add(cluster["fingerprint"])
        baseline = matched_by_id.get(id(cluster))
        baselines = (baseline,) if baseline is not None else ambiguous_by_id.get(id(cluster), ())
        if not baselines:
            cand["lineages"].append(_cluster_lineage(cluster, None))
            cand["requires_review"] = True
            continue
        for b in baselines:
            cand["lineages"].append(_cluster_lineage(cluster, b))
            bkey = (b["kind"], b["tier"], b["fingerprint"])
            if bkey in accepted_metadata:
                cand["previous_reviews"][bkey] = {
                    "tier": b["tier"],
                    "fingerprint": b["fingerprint"],
                    **accepted_metadata[bkey],
                }
        cur_members = {m["fingerprint"] for m in cluster["members"]}
        base_members = {m["fingerprint"] for m in baseline["members"]} if baseline is not None else set()
        bkey = (baseline["kind"], baseline["tier"], baseline["fingerprint"]) if baseline is not None else None
        if (
            baseline is not None
            and cluster["fingerprint"] == baseline["fingerprint"]
            and cur_members == base_members
            and bkey in accepted_metadata
        ):
            cand["preserved_reviews"].append(
                {"tier": baseline["tier"], "fingerprint": baseline["fingerprint"], **accepted_metadata[bkey]}
            )
        else:
            cand["requires_review"] = True

    review_candidates: list[dict[str, Any]] = []
    for ck in sorted(grouped):
        cand = grouped[ck]
        meta = _preserved_group_review(cand["preserved_reviews"]) if not cand["requires_review"] else None
        if meta is None:
            meta = {"classification": "unclassified", "reason": "", "owner": ""}
        review_candidates.append(
            {
                "candidate_key": cand["candidate_key"],
                "review_key": cand["review_key"],
                "kind": cand["kind"],
                "tiers": sorted(cand["tiers"]),
                "cluster_fingerprints": sorted(cand["cluster_fingerprints"]),
                **meta,
                "previous_reviews": [cand["previous_reviews"][k] for k in sorted(cand["previous_reviews"])],
                "lineages": _merge_lineages(cand["lineages"]),
            }
        )

    removed_candidates = _review_candidates_from_findings(
        [{"code": "stale_baseline", "lineage": _cluster_lineage(None, c)} for c in matches.accepted_only]
    )
    return review_candidates, removed_candidates


def _run_propose_baseline(args: argparse.Namespace) -> int:
    _validate_proposal_output(args)
    if args.output.exists() and not args.replace:
        raise ContractError(f"The proposal already exists; review it before using --replace: {args.output}")
    if args.registry is not None and args.output.resolve() == args.registry.resolve():
        raise ContractError("The proposal cannot be written directly to the versioned registry")
    current_raw = _load_json(args.manifest, "manifest")
    current = _normalize_document(current_raw, accepted=False, label="manifest")
    source_metadata = _required_source_metadata(current_raw, "manifest")
    accepted_metadata: dict[tuple[str, str, str], dict[str, str]] = {}
    registry: dict[str, Any] | None = None
    if args.registry is not None and args.registry.is_file():
        registry_raw = _load_json(args.registry, "registry")
        registry = _normalize_document(registry_raw, accepted=True, label="registry")
        accepted_metadata = _accepted_review_metadata(registry_raw, registry)

    proposal_clusters = [
        {**c, "candidate_key": _candidate_key(c), "review_key": _review_key(c)}
        for c in sorted(current["clusters"], key=lambda item: (item["kind"], item["tier"], item["fingerprint"]))
    ]
    review_candidates, removed_candidates = _proposal_review_projection(current, registry, accepted_metadata)
    proposal = {
        "schema_version": SCHEMA_VERSION,
        "profile_fingerprint": current["profile_fingerprint"],
        **source_metadata,
        "accepted_clusters": proposal_clusters,
        "review_candidates": review_candidates,
        "removed_candidates": removed_candidates,
    }
    content = (json.dumps(proposal, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    if len(content) > MAX_ARTIFACT_BYTES:
        raise ContractError("The baseline proposal exceeds the 4 MiB limit")
    _write_atomic(args.output, content)
    result = {
        "schema_version": SCHEMA_VERSION,
        "status": "proposed",
        "profile_fingerprint": current["profile_fingerprint"],
        "cluster_count": len(proposal_clusters),
        "review_candidate_count": len(review_candidates),
        "unclassified_count": sum(c["classification"] == "unclassified" for c in review_candidates),
    }
    _attach_source_metadata(result, source_metadata)
    sys.stdout.buffer.write(_encode_result(result))
    return 0


# ---------------------------------------------------------------------------
# Slopo v0.9.1 SQLite (schema v3) & Markdown report collection
# ---------------------------------------------------------------------------


def _load_slopo_units(
    database: Path,
) -> tuple[list[dict[str, Any]], dict[tuple[str, int, int], list[_UnitCandidate]], set[str]]:
    if not database.is_file():
        raise ContractError(f"Slopo database does not exist: {database}")
    try:
        with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
            file_rows = connection.execute("SELECT path FROM files ORDER BY path").fetchall()
            columns = {row[1] for row in connection.execute("PRAGMA table_info(code_units)").fetchall()}
            if "context" in columns:
                label_column = "cu.context"
            elif "name" in columns:
                label_column = "cu.name"
            else:
                raise ContractError(f"Slopo database code_units table lacks context/name column: {database}")
            body_select = "cu.body" if "body" in columns else "''"
            rows = connection.execute(
                f"""
                SELECT f.path, {label_column}, {body_select}, cu.start_line, cu.end_line, cu.body_hash
                FROM code_units AS cu
                JOIN files AS f ON f.id = cu.file_id
                ORDER BY f.path, COALESCE({label_column}, ''), cu.body_hash, cu.start_line, cu.end_line, cu.id
                """
            ).fetchall()
    except sqlite3.Error as error:
        raise ContractError(f"Slopo database does not match the expected schema: {database}: {error}") from error

    source_paths = {_require_path(row[0], "Slopo DB file path") for row in file_rows}
    if len(source_paths) != len(file_rows):
        raise ContractError("Slopo database contains duplicate source paths")

    ordinal_by_identity: dict[tuple[str, str, str], int] = {}
    units: list[dict[str, Any]] = []
    by_location: dict[tuple[str, int, int], list[_UnitCandidate]] = {}
    for path_val, context_val, body_val, start_line, end_line, body_hash_val in rows:
        path = _require_path(path_val, "Slopo DB file path")
        body_hash = _require_sha256(body_hash_val, "Slopo DB body_hash", prefixed=False)
        symbol = _unit_symbol(context_val, body_hash)
        norm_context = " ".join(context_val.split()) if isinstance(context_val, str) and context_val.strip() else None
        body = body_val if isinstance(body_val, str) else ""
        identity = (path, symbol, body_hash)
        ordinal = ordinal_by_identity.get(identity, 0) + 1
        ordinal_by_identity[identity] = ordinal
        member = _normalize_member(
            {"path": path, "symbol": symbol, "body_hash": body_hash, "ordinal": ordinal},
            "Slopo database occurrence",
            require_fingerprint=False,
        )
        units.append(member)
        by_location.setdefault((path, start_line, end_line), []).append(
            _UnitCandidate(member=member, normalized_context=norm_context, body_hash=body_hash, body=body)
        )
    return units, by_location, source_paths


def _exact_clusters(units: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_body_hash: dict[str, list[dict[str, Any]]] = {}
    for unit in units:
        by_body_hash.setdefault(unit["body_hash"], []).append(unit)
    return [
        _normalize_cluster(
            {"kind": "exact", "tier": "exact", "members": members},
            f"exact cluster {body_hash}",
            accepted=False,
        )
        for body_hash, members in sorted(by_body_hash.items())
        if len(members) > 1
    ]


def _index_cluster_unit_counts(index_path: Path) -> dict[str, int]:
    text = index_path.read_text(encoding="utf-8")
    counts: dict[str, int] = {}
    for match in REPORT_INDEX_ROW_PATTERN.finditer(text):
        filename = match.group("file")
        if filename in counts:
            raise ContractError(f"The Slopo report index references {filename} more than once")
        counts[filename] = int(match.group("units"))
    return counts


def _parse_group_body(
    normalized: str,
    body_open_end: int,
    group_num: int,
    locations: list[tuple[str, int, int]],
    units_by_location: dict[tuple[str, int, int], list[_UnitCandidate]],
) -> tuple[str, int]:
    """Find the exact body fence end grounded against SQLite unit bodies/hashes and next group header."""
    next_header = f"\n\n### ______ {group_num + 1} ______\n\n"
    candidates = [cand for loc in locations for cand in units_by_location.get(loc, ())]
    candidate_bodies = sorted({c.body for c in candidates if c.body}, key=len, reverse=True)
    candidate_hashes = {c.body_hash for c in candidates}

    # 1. Exact grounded match against SQLite unit bodies (100% immune to literal ``` or fake headers inside body).
    for body in candidate_bodies:
        end_body = body_open_end + len(body)
        if not normalized.startswith(body, body_open_end):
            continue
        if not normalized.startswith("\n```", end_body):
            continue
        after_close = end_body + len("\n```")
        if after_close == len(normalized):
            return body, after_close
        if normalized.startswith(next_header, after_close):
            return body, after_close + len(next_header)

    # 2. Fallback for formatting-variant reports: match closing fence + next group header (or EOF)
    #    whose whitespace-collapsed body_hash matches a SQLite candidate at these locations.
    search_pos = body_open_end
    valid_boundaries: list[tuple[str, int]] = []
    while True:
        close_idx = normalized.find("\n```", search_pos)
        if close_idx == -1:
            break
        after_close = close_idx + len("\n```")
        next_pos: int | None = None
        if after_close == len(normalized):
            next_pos = after_close
        elif normalized.startswith(next_header, after_close):
            next_pos = after_close + len(next_header)
        if next_pos is not None:
            body_text = normalized[body_open_end:close_idx]
            if not candidate_hashes or _hash_body(body_text) in candidate_hashes:
                valid_boundaries.append((body_text, next_pos))
        search_pos = close_idx + 1
    if len(valid_boundaries) == 1:
        return valid_boundaries[0]
    raise ContractError(f"Could not unambiguously ground body boundary for report group {group_num}")


def _parse_v3_cluster_groups(
    text: str,
    units_by_location: dict[tuple[str, int, int], list[_UnitCandidate]],
) -> list[tuple[list[tuple[tuple[str, int, int], str | None]], str]]:
    """Parse all v0.9.1 body-hash groups sequentially, grounded against SQLite units, failing closed."""
    normalized = text.replace("\r\n", "\n").rstrip("\n")
    first_match = re.search(r"^Hash: `[^`\n]+`\n\n### ______ 1 ______\n\n", normalized, re.MULTILINE)
    if first_match is None:
        raise ContractError("The Slopo cluster report does not contain a valid v3 group 1 header")
    pos = first_match.end()
    length = len(normalized)
    group_num = 1
    parsed_groups: list[tuple[list[tuple[tuple[str, int, int], str | None]], str]] = []

    while pos < length:
        subgroups: list[tuple[tuple[str, int, int], str | None]] = []
        group_locations: list[tuple[str, int, int]] = []
        body_text: str | None = None

        while pos < length:
            while pos < length and normalized[pos] == "\n":
                pos += 1
            locations: list[tuple[str, int, int]] = []
            while pos < length:
                line_end = normalized.find("\n", pos)
                line = normalized[pos:] if line_end == -1 else normalized[pos:line_end]
                occ = REPORT_OCCURRENCE_PATTERN.fullmatch(line)
                if occ is None:
                    break
                loc = (occ.group("path"), int(occ.group("start")), int(occ.group("end")))
                locations.append(loc)
                group_locations.append(loc)
                pos = length if line_end == -1 else line_end + 1
                while pos < length and normalized[pos] == "\n":
                    pos += 1
            if not locations:
                raise ContractError(f"Missing occurrence header in report group {group_num}")
            fence_open = REPORT_FENCE_OPEN_PATTERN.match(normalized, pos)
            if fence_open is None:
                raise ContractError(f"Missing fenced block in report group {group_num}")
            # Check if this fence is a context block (signature/header) rather than the group's body fence.
            has_any_context_candidate = any(
                cand.normalized_context is not None
                for loc in locations
                for cand in units_by_location.get(loc, ())
            )
            next_delim = normalized.find("\n```\n\n", fence_open.end())
            is_context_fence = False
            if has_any_context_candidate and next_delim != -1:
                after_pos = next_delim + len("\n```\n\n")
                after_line_end = normalized.find("\n", after_pos)
                after_line = normalized[after_pos:] if after_line_end == -1 else normalized[after_pos:after_line_end]
                if REPORT_OCCURRENCE_PATTERN.fullmatch(after_line) is not None or after_line.startswith("```"):
                    is_context_fence = True
            if is_context_fence:
                ctx_raw = normalized[fence_open.end() : next_delim]
                norm_ctx = " ".join(ctx_raw.split()) if ctx_raw.strip() else None
                subgroups.extend((loc, norm_ctx) for loc in locations)
                pos = next_delim + len("\n```\n\n")
                if pos < length and normalized.startswith("```", pos):
                    body_open = REPORT_FENCE_OPEN_PATTERN.match(normalized, pos)
                    if body_open is None:
                        raise ContractError(f"Malformed body fence in report group {group_num}")
                    body_text, pos = _parse_group_body(
                        normalized, body_open.end(), group_num, group_locations, units_by_location
                    )
                    break
                continue
            # Otherwise this fence is the group's body fence directly (context was None).
            subgroups.extend((loc, None) for loc in locations)
            body_text, pos = _parse_group_body(
                normalized, fence_open.end(), group_num, group_locations, units_by_location
            )
            break

        if not subgroups or body_text is None:
            raise ContractError(f"Incomplete report group {group_num}")
        parsed_groups.append((subgroups, body_text))
        group_num += 1

    if not parsed_groups:
        raise ContractError("The Slopo cluster report contained no parsed groups")
    return parsed_groups


def _resolve_report_occurrence(
    location: tuple[str, int, int],
    candidates: list[_UnitCandidate] | None,
    section_body_hash: str | None,
    section_context: str | None,
    used_fingerprints: set[str],
) -> dict[str, Any]:
    if not candidates:
        raise ContractError(
            "The Slopo report references an occurrence missing from the database: "
            f"{location[0]}:{location[1]}-{location[2]}"
        )
    if len(candidates) == 1:
        chosen = candidates[0].member
        used_fingerprints.add(chosen["fingerprint"])
        return chosen
    matched = [c for c in candidates if section_body_hash is not None and c.body_hash == section_body_hash]
    if len(matched) > 1:
        ctx_matched = [c for c in matched if c.normalized_context == section_context]
        if ctx_matched:
            matched = ctx_matched
    available = [c for c in matched if c.member["fingerprint"] not in used_fingerprints]
    if len(available) == 1 or (
        len(available) > 1
        and len({(c.body_hash, c.normalized_context) for c in available}) == 1
    ):
        chosen = available[0].member
        used_fingerprints.add(chosen["fingerprint"])
        return chosen
    raise ContractError(f"Slopo database contains an ambiguous location: {location[0]}:{location[1]}-{location[2]}")


def _semantic_clusters(
    report_directory: Path,
    tier: str,
    units_by_location: dict[tuple[str, int, int], list[_UnitCandidate]],
) -> list[dict[str, Any]]:
    index_path = report_directory / "index.md"
    if not index_path.is_file():
        raise ContractError(f"The {tier} Slopo report is incomplete: {index_path} is missing")
    expected_counts = _index_cluster_unit_counts(index_path)
    clusters: list[dict[str, Any]] = []
    for cluster_path in sorted(report_directory.glob("cluster-*.md")):
        text = cluster_path.read_text(encoding="utf-8")
        groups = _parse_v3_cluster_groups(text, units_by_location)
        members: list[dict[str, Any]] = []
        used_fingerprints: set[str] = set()
        for subgroups, section_body in groups:
            section_body_hash = _hash_body(section_body)
            for location, section_context in subgroups:
                members.append(
                    _resolve_report_occurrence(
                        location,
                        units_by_location.get(location),
                        section_body_hash,
                        section_context,
                        used_fingerprints,
                    )
                )
        expected_units = expected_counts.get(cluster_path.name)
        if expected_units is None:
            raise ContractError(
                f"The Slopo report index does not provide a valid Code units count for {cluster_path.name}"
            )
        if len(members) != expected_units:
            raise ContractError(
                f"The Slopo cluster report {cluster_path.name} parsed {len(members)} occurrences, "
                f"expected {expected_units} from index.md"
            )
        if len(members) < 2:
            raise ContractError(f"The Slopo cluster report does not contain two members: {cluster_path}")
        if len({m["body_hash"] for m in members}) < 2:
            continue
        clusters.append(
            _normalize_cluster(
                {"kind": "semantic", "tier": tier, "members": members},
                f"semantic cluster {cluster_path.name}",
                accepted=False,
            )
        )
    return clusters


def _collect_manifest(
    *,
    db: Path,
    main_report: Path,
    loose_report: Path,
    profile_fingerprint: str,
    repository_root: Path,
    source_directory: Path,
    output: Path,
) -> dict[str, Any]:
    profile_fp = _require_sha256(profile_fingerprint, "--profile-fingerprint", prefixed=True)
    units, units_by_location, indexed_paths = _load_slopo_units(db)
    clusters = [
        *_exact_clusters(units),
        *_semantic_clusters(main_report, "main", units_by_location),
        *_semantic_clusters(loose_report, "loose", units_by_location),
    ]
    source_paths = _repository_scope_paths(repository_root, source_directory, indexed_paths)
    source_metadata = _source_metadata(repository_root, source_paths)
    cluster_keys = [(c["kind"], c["tier"], c["fingerprint"]) for c in clusters]
    if len(cluster_keys) != len(set(cluster_keys)):
        raise ContractError("Slopo files contain a duplicate cluster fingerprint")
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "profile_fingerprint": profile_fp,
        **source_metadata,
        "clusters": sorted(clusters, key=lambda c: (c["kind"], c["tier"], c["fingerprint"])),
    }
    content = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    if len(content) > MAX_ARTIFACT_BYTES:
        raise ContractError("The manifest exceeds the 4 MiB limit")
    _write_atomic(output, content)
    return manifest


def _run_collect_manifest(args: argparse.Namespace) -> int:
    inferred_profile = _profile_from_path(args.db, ".db") or _profile_name()
    token = _ACTIVE_PROFILE.set(inferred_profile)
    try:
        args.output = _validate_standalone_output(
            args.output,
            label="The manifest output file",
            repository_root=args.repository_root,
            allowed_roles={"local manifest"},
            direct_inputs={"Slopo DB": args.db, "main report": args.main_report, "loose report": args.loose_report},
        )
    finally:
        _ACTIVE_PROFILE.reset(token)
    manifest = _collect_manifest(
        db=args.db,
        main_report=args.main_report,
        loose_report=args.loose_report,
        profile_fingerprint=args.profile_fingerprint,
        repository_root=args.repository_root,
        source_directory=args.source_directory,
        output=args.output,
    )
    clusters = manifest["clusters"]
    result = {
        "schema_version": SCHEMA_VERSION,
        "status": "collected",
        "profile_fingerprint": manifest["profile_fingerprint"],
        "cluster_count": len(clusters),
        "exact_cluster_count": sum(c["kind"] == "exact" for c in clusters),
        "semantic_cluster_count": sum(c["kind"] == "semantic" for c in clusters),
    }
    _attach_source_metadata(result, manifest)
    sys.stdout.buffer.write(_encode_result(result))
    return 0


# ---------------------------------------------------------------------------
# Toolchain, Ollama, and profile validation
# ---------------------------------------------------------------------------


def _toolchain_value(raw: dict[str, Any], section: str, key: str) -> Any:
    section_value = raw.get(section)
    if not isinstance(section_value, dict) or key not in section_value:
        raise ContractError(f"toolchain.{section}.{key} is missing")
    return section_value[key]


def _canonical_ollama_model(value: Any, label: str, *, require_provider: bool) -> str:
    model = _require_string(value, label)
    if require_provider:
        if not model.startswith("ollama/"):
            raise ContractError(f"{label} must use the ollama provider", code="model_binding_mismatch")
        model = model.removeprefix("ollama/")
    elif model.startswith("ollama/"):
        model = model.removeprefix("ollama/")
    if not model or any(ch.isspace() for ch in model) or model.startswith("/") or model.endswith("/"):
        raise ContractError(f"{label} contains an invalid Ollama model name", code="model_binding_mismatch")
    if ":" not in model.rsplit("/", 1)[-1]:
        model = f"{model}:latest"
    return model.casefold()


def _reject_forbidden_embedding_params(config: dict[str, Any], label: str) -> None:
    params = config.get("embedding_params")
    if params is not None and params != {}:
        raise ContractError(
            f"{label}.embedding_params must be empty or omitted so local Ollama endpoint binding cannot be overridden",
            code="embedding_params_forbidden",
        )


def _validated_toolchain(path: Path, main_config: Path, loose_config: Path) -> tuple[dict[str, Any], str]:
    toolchain = _load_json(path, "toolchain")
    if toolchain.get("schema_version") != SCHEMA_VERSION:
        raise ContractError(f"toolchain.schema_version must equal {SCHEMA_VERSION}")
    profile_configs: dict[str, dict[str, Any]] = {}
    for name, cfg_path in (("main", main_config), ("loose", loose_config)):
        entry = _toolchain_value(toolchain, "profiles", name)
        expected_hash = _require_sha256(
            entry.get("sha256") if isinstance(entry, dict) else None,
            f"toolchain.profiles.{name}.sha256",
            prefixed=False,
        )
        if _sha256_file(cfg_path, f"Slopo {name} config") != expected_hash:
            raise ContractError(
                f"The {name} Slopo configuration differs from its pinned SHA-256", code="profile_config_mismatch"
            )
        cfg = _load_yaml_config(cfg_path, f"Slopo {name} config")
        _reject_forbidden_embedding_params(cfg, f"Slopo {name} config")
        profile_configs[name] = cfg

    ollama = toolchain.get("ollama")
    if not isinstance(ollama, dict):
        raise ContractError("toolchain.ollama must be a JSON object")
    slopo_model = _require_string(ollama.get("slopo_model"), "toolchain.ollama.slopo_model")
    if any(cfg.get("embedding_model") != slopo_model for cfg in profile_configs.values()):
        raise ContractError(
            "toolchain.ollama.slopo_model does not match the Slopo profile embedding_model",
            code="model_profile_mismatch",
        )
    installed_model = _require_string(ollama.get("installed_model"), "toolchain.ollama.installed_model")
    if _canonical_ollama_model(slopo_model, "toolchain.ollama.slopo_model", require_provider=True) != _canonical_ollama_model(
        installed_model, "toolchain.ollama.installed_model", require_provider=False
    ):
        raise ContractError(
            "The Slopo profile model does not match the Ollama model with the pinned checksum",
            code="model_binding_mismatch",
        )
    if _require_string(ollama.get("url_env"), "toolchain.ollama.url_env") != "OLLAMA_API_BASE":
        raise ContractError("toolchain.ollama.url_env must equal OLLAMA_API_BASE", code="model_url_env_mismatch")

    runtime = toolchain.get("runtime")
    if not isinstance(runtime, dict):
        raise ContractError("toolchain.runtime must be a JSON object")
    timeouts = runtime.get("native_timeouts_seconds")
    if not isinstance(timeouts, dict) or set(timeouts) != NATIVE_TIMEOUT_COMMANDS:
        raise ContractError("toolchain.runtime.native_timeouts_seconds contains an incomplete command set")
    for command, timeout in timeouts.items():
        _require_positive_int(timeout, f"toolchain.runtime.native_timeouts_seconds.{command}")
    _require_positive_int(runtime.get("scope_probe_timeout_seconds"), "toolchain.runtime.scope_probe_timeout_seconds")
    if runtime.get("native_command_output_max_bytes") != MAX_NATIVE_COMMAND_OUTPUT_BYTES:
        raise ContractError("toolchain.runtime.native_command_output_max_bytes does not match the output limit")
    evidence = toolchain.get("evidence")
    if (
        not isinstance(evidence, dict)
        or evidence.get("max_findings") != MAX_FINDINGS
        or evidence.get("max_bytes") != MAX_OUTPUT_BYTES
    ):
        raise ContractError("toolchain.evidence does not match the bounded-evidence policy")
    canonical = json.dumps(toolchain, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return toolchain, _digest("slopo-ratchet-profile-v1", canonical)


def _native_timeout(toolchain: dict[str, Any], command: str) -> int:
    return _require_positive_int(
        toolchain["runtime"]["native_timeouts_seconds"].get(command),
        f"toolchain.runtime.native_timeouts_seconds.{command}",
    )


def _local_ollama_url(raw_url: str) -> str:
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ContractError("Ollama URL must point to a local HTTP address", code="remote_model_forbidden")
    if parsed.path not in {"", "/"} or parsed.params or parsed.query or parsed.fragment:
        raise ContractError("Ollama URL must contain only a local origin", code="invalid_ollama_url")
    return raw_url.rstrip("/")


def _check_model(toolchain: dict[str, Any], ollama_url_override: str | None) -> tuple[str, str]:
    ollama = toolchain.get("ollama")
    if not isinstance(ollama, dict):
        raise ContractError("toolchain.ollama must be a JSON object")
    url_env = _require_string(ollama.get("url_env"), "toolchain.ollama.url_env")
    default_url = _require_string(ollama.get("default_url"), "toolchain.ollama.default_url")
    ollama_url = _local_ollama_url(ollama_url_override or os.environ.get(url_env) or default_url)
    try:
        with urllib.request.urlopen(f"{ollama_url}/api/tags", timeout=3) as response:
            payload = response.read(MAX_OUTPUT_BYTES + 1)
    except (OSError, urllib.error.URLError) as error:
        raise ContractError(
            f"Ollama is unavailable at the pinned local address: {ollama_url}. "
            f"Start Ollama manually; preflight does not start processes or download models: {error}",
            code="ollama_unavailable",
        ) from error
    if len(payload) > MAX_OUTPUT_BYTES:
        raise ContractError("The Ollama model list exceeds the 256 KiB limit", code="model_inventory_too_large")
    try:
        inventory = json.loads(payload)
    except json.JSONDecodeError as error:
        raise ContractError("Ollama returned an invalid model list", code="invalid_model_inventory") from error
    models = inventory.get("models") if isinstance(inventory, dict) else None
    if not isinstance(models, list):
        raise ContractError("The Ollama model list does not contain a models array", code="invalid_model_inventory")
    installed_model = _require_string(ollama.get("installed_model"), "toolchain.ollama.installed_model")
    wanted = _canonical_ollama_model(installed_model, "toolchain.ollama.installed_model", require_provider=False)
    expected_digest = _require_sha256(ollama.get("model_digest"), "toolchain.ollama.model_digest", prefixed=False)
    matching = []
    for model in models:
        if not isinstance(model, dict):
            continue
        with suppress(ContractError):
            if _canonical_ollama_model(model.get("name"), "Ollama models[].name", require_provider=False) == wanted:
                matching.append(model)
    if not matching:
        raise ContractError(
            f"The pinned Ollama model is not installed: {installed_model}. "
            "Install the approved model in advance; preflight does not run ollama pull",
            code="missing_model",
        )
    if matching[0].get("digest") != expected_digest:
        raise ContractError(
            f"The Ollama model checksum differs from the pinned value: {installed_model}",
            code="model_digest_mismatch",
        )
    return expected_digest, ollama_url


def _resolved_repository_path(repository_root: Path, raw_value: Any, label: str) -> Path:
    resolved = (repository_root / _require_path(raw_value, label)).resolve()
    try:
        resolved.relative_to(repository_root.resolve())
    except ValueError as error:
        raise ContractError(f"{label} is outside the repository") from error
    return resolved


def _paths_overlap(left: Path, right: Path) -> bool:
    if _paths_alias(left, right):
        return True
    left_res = left.resolve(strict=False)
    right_res = right.resolve(strict=False)
    return left_res.is_relative_to(right_res) or right_res.is_relative_to(left_res)


def _validate_profile_artifact_isolation(repository_root: Path, artifacts: dict[str, Path]) -> None:
    """Prevent a profile's native DB/cache/reports/logs from colliding with each other or any sibling profile."""
    local_root = _resolved_local_root(repository_root)
    slopo_root = repository_root.resolve() / ".slopo"
    profile = _profile_name()
    db = artifacts["database"]
    own_mutated: dict[str, Path] = {
        "db_file": db,
        "index cache marker": db.with_name(f"{db.name}.cache.json"),
        "main report_dir": artifacts["main_report"],
        "loose report_dir": artifacts["loose_report"],
    }
    if "agent_log_file" in artifacts:
        own_mutated["agent_log_file"] = artifacts["agent_log_file"]

    # 1. Own native artifacts must not alias or nest inside each other.
    own_items = list(own_mutated.items())
    for i, (left_label, left_path) in enumerate(own_items):
        for right_label, right_path in own_items[i + 1 :]:
            if _paths_overlap(left_path, right_path):
                raise ContractError(
                    f"Profile {profile} {left_label} must not overlap with {right_label}",
                    code="output_path_collision",
                )

    # 2. Must not overlap with current profile's own harness artifacts or any sibling profile's local artifacts.
    protected_targets: dict[str, Path] = {
        f"profile {profile} manifest": local_root / f"{profile}-current.json",
        f"profile {profile} evidence": local_root / f"{profile}-evidence.json",
        f"profile {profile} reviewed proposal": local_root / f"{profile}-reviewed-proposal.json",
        f"profile {profile} Slopo log": local_root / f"{profile}-slopo.log",
        f"profile {profile} lock": local_root / f"{profile}.lock",
    }
    for other in _discovered_profiles(repository_root):
        if other == profile:
            continue
        other_db = local_root / f"{other}.db"
        protected_targets.update(
            {
                f"other profile {other} DB": other_db,
                f"other profile {other} cache marker": other_db.with_name(f"{other_db.name}.cache.json"),
                f"other profile {other} main report": local_root / f"{other}-report",
                f"other profile {other} loose report": local_root / f"{other}-report-loose",
                f"other profile {other} manifest": local_root / f"{other}-current.json",
                f"other profile {other} evidence": local_root / f"{other}-evidence.json",
                f"other profile {other} reviewed proposal": local_root / f"{other}-reviewed-proposal.json",
                f"other profile {other} Slopo log": local_root / f"{other}-slopo.log",
                f"other profile {other} agent log": local_root / f"{other}-agent.log",
                f"other profile {other} lock": local_root / f"{other}.lock",
            }
        )
        for cfg_name in (f"{other}.yaml", f"{other}-loose.yaml"):
            cfg_path = slopo_root / cfg_name
            if not cfg_path.is_file() or cfg_path.is_symlink():
                continue
            with suppress(ContractError):
                cfg = _load_yaml_config(cfg_path, f"profile {other} config")
                for key, suffix in (("db_file", "DB"), ("report_dir", "report"), ("agent_log_file", "agent log")):
                    raw_val = cfg.get(key)
                    if isinstance(raw_val, str):
                        resolved = _resolved_repository_path(repository_root, raw_val, key)
                        protected_targets[f"other profile {other} configured {suffix} ({cfg_name})"] = resolved
                        if key == "db_file":
                            protected_targets[f"other profile {other} configured cache ({cfg_name})"] = (
                                resolved.with_name(f"{resolved.name}.cache.json")
                            )

    for own_label, own_path in own_mutated.items():
        for target_label, target_path in protected_targets.items():
            if _paths_overlap(own_path, target_path):
                raise ContractError(
                    f"Profile {profile} {own_label} collides with {target_label}",
                    code="output_path_collision",
                )


def _profile_artifacts(
    repository_root: Path,
    main_config_path: Path,
    loose_config_path: Path,
) -> dict[str, Path]:
    main = _load_yaml_config(main_config_path, "main config")
    loose = _load_yaml_config(loose_config_path, "loose config")
    _reject_forbidden_embedding_params(main, "main config")
    _reject_forbidden_embedding_params(loose, "loose config")
    for key in SHARED_PROFILE_KEYS:
        if main.get(key) != loose.get(key):
            raise ContractError(f"The main and loose Slopo profiles differ on shared field: {key}")
    source_dir = _resolved_repository_path(repository_root, main.get("source_dir"), "source_dir")
    database = _resolved_repository_path(repository_root, main.get("db_file"), "db_file")
    ignore_file = _resolved_repository_path(repository_root, main.get("ignore_file"), "ignore_file")
    main_report = _resolved_repository_path(repository_root, main.get("report_dir"), "main report_dir")
    loose_report = _resolved_repository_path(repository_root, loose.get("report_dir"), "loose report_dir")
    local_root = (repository_root / ".slopo" / "local").resolve()
    local_checked: list[tuple[Path, str]] = [
        (database, "db_file"),
        (main_report, "main report_dir"),
        (loose_report, "loose report_dir"),
    ]
    artifacts: dict[str, Path] = {
        "source_dir": source_dir,
        "database": database,
        "main_report": main_report,
        "loose_report": loose_report,
    }
    if main.get("agent_log_file") is not None:
        agent_log = _resolved_repository_path(repository_root, main.get("agent_log_file"), "agent_log_file")
        local_checked.append((agent_log, "agent_log_file"))
        artifacts["agent_log_file"] = agent_log
    for path, label in local_checked:
        try:
            path.relative_to(local_root)
        except ValueError as error:
            raise ContractError(f"{label} must be located inside .slopo/local/") from error
    if not source_dir.is_dir():
        raise ContractError(f"Slopo source_dir does not exist: {source_dir}")
    if ignore_file.is_file():
        active = [
            line.split("#", 1)[0].strip()
            for line in ignore_file.read_text(encoding="utf-8").splitlines()
            if line.split("#", 1)[0].strip()
        ]
        if active:
            raise ContractError(
                "The native Slopo ignore list must remain empty so the accepted-similarity registry sees every cluster",
                code="native_ignore_not_empty",
            )
    _validate_profile_artifact_isolation(repository_root, artifacts)
    return artifacts


# ---------------------------------------------------------------------------
# Bounded process runner & source identity hashing
# ---------------------------------------------------------------------------


def _terminate_process_group(process: subprocess.Popen[bytes]) -> None:
    with suppress(PermissionError, ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=PROCESS_TERMINATION_GRACE_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    with suppress(PermissionError, ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)
    try:
        process.wait(timeout=PROCESS_TERMINATION_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=PROCESS_TERMINATION_GRACE_SECONDS)


def _run_bounded_process(
    arguments: list[str],
    *,
    cwd: Path | None,
    timeout_seconds: int,
    max_output_bytes: int,
    environment: dict[str, str] | None = None,
) -> _ProcessResult:
    try:
        process = subprocess.Popen(
            arguments,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=environment,
            start_new_session=True,
        )
    except OSError:
        return _ProcessResult(None, b"", f"sha256:{hashlib.sha256().hexdigest()}", False, False, True)

    assert process.stdout is not None
    fd = process.stdout.fileno()
    os.set_blocking(fd, False)
    selector = selectors.DefaultSelector()
    selector.register(fd, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout_seconds
    output = bytearray()
    output_size = 0
    hasher = hashlib.sha256()
    timed_out = False
    overflow = False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _terminate_process_group(process)
                break
            if not selector.select(min(0.1, remaining)):
                continue
            try:
                chunk = os.read(fd, 64 * 1024)
            except BlockingIOError:
                continue
            if not chunk:
                break
            hasher.update(chunk)
            output_size += len(chunk)
            room = max_output_bytes - len(output)
            if room > 0:
                output.extend(chunk[:room])
            if output_size > max_output_bytes:
                overflow = True
                _terminate_process_group(process)
                break
    finally:
        selector.close()
        process.stdout.close()
        if process.poll() is None:
            try:
                process.wait(timeout=PROCESS_TERMINATION_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                _terminate_process_group(process)

    return _ProcessResult(process.poll(), bytes(output), f"sha256:{hasher.hexdigest()}", timed_out, overflow, False)


def _run_process_bytes(
    arguments: list[str],
    *,
    cwd: Path | None = None,
    timeout_seconds: int = 30,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> bytes:
    result = _run_bounded_process(arguments, cwd=cwd, timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes)
    if result.launch_failed:
        raise ContractError(f"Could not run preflight command: {arguments[0]}")
    if result.overflow:
        raise ContractError(f"Preflight command output exceeded the limit: {arguments[0]}")
    if result.timed_out:
        raise ContractError(f"Preflight command exceeded the time limit: {arguments[0]}")
    if result.returncode != 0:
        details = result.output.decode("utf-8", errors="replace").strip()[-2000:]
        raise ContractError(f"Preflight command failed: {arguments[0]}: {details}")
    return result.output


def _run_process(
    arguments: list[str],
    *,
    cwd: Path | None = None,
    timeout_seconds: int = 30,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
) -> str:
    return (
        _run_process_bytes(arguments, cwd=cwd, timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes)
        .decode("utf-8", errors="replace")
        .strip()
    )


def _repository_scope_paths(repository_root: Path, source_directory: Path, source_paths: set[str]) -> set[str]:
    root = repository_root.resolve()
    source = source_directory.resolve()
    try:
        source.relative_to(root)
    except ValueError as error:
        raise ContractError("The source directory is outside the analyzed repository") from error
    repository_paths: set[str] = set()
    for sp in source_paths:
        rel_src = _require_path(sp, "Slopo source path")
        try:
            rel_repo = (source / rel_src).relative_to(root).as_posix()
        except ValueError as error:
            raise ContractError("The Slopo source path is outside the analyzed repository") from error
        repository_paths.add(_require_path(rel_repo, "repository source path"))
    if len(repository_paths) != len(source_paths):
        raise ContractError("The analysis scope contains ambiguous source paths")
    return repository_paths


def _source_content_digest_and_file_digests(
    repository_root: Path,
    source_scope_paths: list[str],
    source_directory: Path | None = None,
) -> tuple[str, dict[str, str]]:
    root = repository_root.resolve()
    resolved_source = source_directory.resolve() if source_directory is not None else None
    aggregate = hashlib.sha256(b"slopo-ratchet-source-content-v1\0")
    source_digests: dict[str, str] = {}
    for relative_path in source_scope_paths:
        candidate = root / relative_path
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(root)
        except (FileNotFoundError, OSError, ValueError) as error:
            raise ContractError(
                f"Pinned-scope source file is unavailable: {relative_path}", code="source_scope_changed"
            ) from error
        if resolved != candidate:
            raise ContractError(
                f"Pinned-scope source file traverses a symbolic link: {relative_path}", code="source_scope_changed"
            )
        file_digest = hashlib.sha256()
        try:
            with candidate.open("rb") as stream:
                before = os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode):
                    raise ContractError(
                        f"Pinned-scope path is not a regular file: {relative_path}", code="source_scope_changed"
                    )
                while chunk := stream.read(SOURCE_READ_CHUNK_BYTES):
                    file_digest.update(chunk)
                after = os.fstat(stream.fileno())
        except OSError as error:
            raise ContractError(
                f"Pinned-scope source file is not readable: {relative_path}", code="source_scope_changed"
            ) from error
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise ContractError(
                f"Source file changed while its checksum was computed: {relative_path}",
                code="source_changed_during_scan",
            )
        path_bytes = relative_path.encode("utf-8")
        aggregate.update(len(path_bytes).to_bytes(8, "big"))
        aggregate.update(path_bytes)
        aggregate.update(file_digest.digest())
        if resolved_source is not None:
            source_rel = resolved.relative_to(resolved_source).as_posix()
            source_digests[source_rel] = file_digest.hexdigest()
    return f"sha256:{aggregate.hexdigest()}", source_digests


def _source_metadata_with_digests(
    repository_root: Path,
    source_scope_paths: set[str] | list[str],
    source_directory: Path | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    root = repository_root.resolve()
    if not root.is_dir():
        raise ContractError(f"The analyzed repository root does not exist: {root}")
    actual_root = Path(_run_process(["git", "-C", str(root), "rev-parse", "--show-toplevel"])).resolve()
    if actual_root != root:
        raise ContractError("--repository-root must point to the analyzed Git repository root")
    revision = _require_git_revision(_run_process(["git", "-C", str(root), "rev-parse", "HEAD"]), "source_revision")
    raw_status = _run_process_bytes(
        ["git", "-C", str(root), "status", "--porcelain=v1", "-z", "--untracked-files=all"],
        timeout_seconds=30,
        max_output_bytes=MAX_ARTIFACT_BYTES,
    )
    all_entries = [entry.decode("utf-8", errors="replace") for entry in raw_status.split(b"\0") if entry]
    entries: list[str] = []
    byte_count = 0
    for entry in all_entries:
        entry_bytes = len(entry.encode("utf-8"))
        if len(entries) >= MAX_SOURCE_STATUS_ENTRIES or byte_count + entry_bytes > MAX_SOURCE_STATUS_BYTES:
            break
        entries.append(entry)
        byte_count += entry_bytes
    normalized_paths = sorted({_require_path(p, "pinned-scope path") for p in source_scope_paths})
    if len(normalized_paths) != len(source_scope_paths):
        raise ContractError("The pinned scope contains duplicate paths")
    if len(normalized_paths) > MAX_SOURCE_SCOPE_PATHS:
        raise ContractError("The pinned scope exceeds the path limit")
    if sum(len(p.encode("utf-8")) for p in normalized_paths) > MAX_SOURCE_SCOPE_PATH_BYTES:
        raise ContractError("The pinned scope exceeds the path-byte limit")
    content_digest, source_digests = _source_content_digest_and_file_digests(root, normalized_paths, source_directory)
    metadata = {
        "source_revision": revision,
        "source_dirty": bool(raw_status),
        "source_status": entries,
        "source_status_digest": f"sha256:{hashlib.sha256(raw_status).hexdigest()}",
        "source_status_truncated": len(entries) != len(all_entries),
        "source_scope_paths": normalized_paths,
        "source_content_digest": content_digest,
    }
    return metadata, source_digests


def _source_metadata(repository_root: Path, source_scope_paths: set[str] | list[str]) -> dict[str, Any]:
    metadata, _digests = _source_metadata_with_digests(repository_root, source_scope_paths)
    return metadata


# ---------------------------------------------------------------------------
# Slopo preflight, pinned scope probe, incremental cache, and native execution
# ---------------------------------------------------------------------------


def _check_slopo(toolchain: dict[str, Any], toolchain_path: Path, source_override: Path | None) -> tuple[str, str, Path]:
    slopo = toolchain.get("slopo")
    if not isinstance(slopo, dict):
        raise ContractError("toolchain.slopo must be a JSON object")
    source_env = _require_string(slopo.get("source_env"), "toolchain.slopo.source_env")
    repository_root = toolchain_path.resolve().parent.parent
    configured = source_override or (
        Path(os.environ[source_env])
        if os.environ.get(source_env)
        else repository_root
        / _require_string(
            slopo.get("default_source_relative_to_repository"),
            "toolchain.slopo.default_source_relative_to_repository",
        )
    )
    source = configured.expanduser().resolve()
    if not source.is_dir():
        raise ContractError(
            f"The pinned Slopo checkout does not exist: {source}. Set SLOPO_SOURCE to a prepared "
            "checkout; preflight does not download packages",
            code="missing_slopo_source",
        )
    expected_rev = _require_git_revision(slopo.get("git_revision"), "toolchain.slopo.git_revision")
    actual_rev = _run_process(["git", "-C", str(source), "rev-parse", "HEAD"])
    if actual_rev != expected_rev:
        raise ContractError("Slopo checkout commit differs from the pinned revision", code="slopo_revision_mismatch")
    expected_origin = _require_string(slopo.get("git_origin"), "toolchain.slopo.git_origin")
    if _run_process(["git", "-C", str(source), "remote", "get-url", "origin"]) != expected_origin:
        raise ContractError("Slopo checkout origin differs from the pinned origin", code="slopo_origin_mismatch")
    if _run_process(["git", "-C", str(source), "status", "--porcelain"]):
        raise ContractError("Slopo checkout contains uncommitted changes", code="slopo_source_dirty")
    version_out = _run_process(["uv", "run", "--offline", "--locked", "--project", str(source), "slopo", "--version"])
    expected_ver = _require_string(slopo.get("version"), "toolchain.slopo.version")
    first_line = version_out.splitlines()[0] if version_out else ""
    if first_line != f"Slopo {expected_ver}":
        raise ContractError("Running Slopo version differs from the pinned version", code="slopo_version_mismatch")
    return expected_ver, actual_rev, source


def _preflight(args: argparse.Namespace) -> tuple[dict[str, Any], Path, str, dict[str, Any]]:
    toolchain, profile_fp = _validated_toolchain(args.toolchain, args.main_config, args.loose_config)
    model_digest, ollama_url = _check_model(toolchain, args.ollama_url)
    slopo_ver, slopo_rev, source = _check_slopo(toolchain, args.toolchain, args.slopo_source)
    return (
        {
            "schema_version": SCHEMA_VERSION,
            "status": "ready",
            "profile_fingerprint": profile_fp,
            "slopo_version": slopo_ver,
            "slopo_revision": slopo_rev,
            "model_digest": model_digest,
        },
        source,
        ollama_url,
        toolchain,
    )


def _run_preflight(args: argparse.Namespace) -> int:
    result, _source, _url, _toolchain = _preflight(args)
    sys.stdout.buffer.write(_encode_result(result))
    return 0


def _pinned_scope_paths(
    slopo_source: Path,
    repository_root: Path,
    main_config_path: Path,
    loose_config_path: Path,
    timeout_seconds: int,
) -> set[str]:
    """Validate both main & loose configs via Slopo v0.9.1 load_config and collect the pinned source file scope."""
    probe = """
import json
import sys
from pathlib import Path

from slopo.config import load_config
from slopo.indexing.scan_filter import ScanFilter
from slopo.indexing.scanner import scan_directory

repository_root = Path(sys.argv[1])
main_cfg = load_config(Path(sys.argv[2]))
load_config(Path(sys.argv[3]))
source_dir = main_cfg.source_dir if main_cfg.source_dir.is_absolute() else repository_root / main_cfg.source_dir
scan_filter = ScanFilter.create(
    exclude=main_cfg.source_dir_exclude,
    include_extensions=main_cfg.include_file_extensions,
)
paths = sorted(scan_directory(source_dir, scan_filter))
print(json.dumps(paths, separators=(",", ":")))
"""
    output = _run_process(
        [
            "uv",
            "run",
            "--offline",
            "--locked",
            "--project",
            str(slopo_source),
            "python",
            "-c",
            probe,
            str(repository_root),
            str(main_config_path),
            str(loose_config_path),
        ],
        cwd=repository_root,
        timeout_seconds=timeout_seconds,
        max_output_bytes=MAX_ARTIFACT_BYTES,
    )
    try:
        raw_paths = json.loads(output)
    except json.JSONDecodeError as error:
        raise ContractError("The pinned Slopo scanner returned an invalid file list") from error
    if not isinstance(raw_paths, list):
        raise ContractError("The pinned Slopo scanner must return an array of files")
    paths = {_require_path(p, "Slopo scanner path") for p in raw_paths}
    if len(paths) != len(raw_paths):
        raise ContractError("The pinned Slopo scanner returned duplicate paths")
    return paths


def _pinned_repository_scope_paths(
    slopo_source: Path,
    repository_root: Path,
    source_directory: Path,
    main_config_path: Path,
    loose_config_path: Path,
    timeout_seconds: int,
) -> tuple[set[str], set[str]]:
    source_paths = _pinned_scope_paths(
        slopo_source, repository_root, main_config_path, loose_config_path, timeout_seconds
    )
    return source_paths, _repository_scope_paths(repository_root, source_directory, source_paths)


def _pinned_update_scope_paths(repository_root: Path) -> tuple[set[str], str]:
    inputs = _canonical_ratchet_inputs(repository_root)
    toolchain_path = inputs["pinned toolchain descriptor"]
    main_cfg = inputs["pinned main profile"]
    loose_cfg = inputs["pinned loose profile"]
    toolchain, profile_fp = _validated_toolchain(toolchain_path, main_cfg, loose_cfg)
    _ver, _rev, slopo_source = _check_slopo(toolchain, toolchain_path, None)
    artifacts = _profile_artifacts(repository_root, main_cfg, loose_cfg)
    _src_paths, repo_paths = _pinned_repository_scope_paths(
        slopo_source,
        repository_root,
        artifacts["source_dir"],
        main_cfg,
        loose_cfg,
        _require_positive_int(
            toolchain["runtime"].get("scope_probe_timeout_seconds"), "toolchain.runtime.scope_probe_timeout_seconds"
        ),
    )
    return repo_paths, profile_fp


def _remove_locked_local_file(path: Path) -> None:
    active_lock = _ACTIVE_LOCAL_LOCK.get()
    if active_lock is None or not _is_locked_local_path(path, active_lock):
        raise ContractError("The local Slopo cache may be replaced only while holding the shared lock", code="unsafe_lock_path")
    _assert_active_local_root()
    try:
        st = os.stat(path.name, dir_fd=active_lock.directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ContractError("The local Slopo cache must consist of separate regular files", code="unsafe_output_path")
    os.unlink(path.name, dir_fd=active_lock.directory_fd)
    os.fsync(active_lock.directory_fd)


def _read_index_cache_marker(path: Path) -> dict[str, Any] | None:
    active_lock = _ACTIVE_LOCAL_LOCK.get()
    if active_lock is None or not _is_locked_local_path(path, active_lock):
        raise ContractError("The Slopo cache marker may be read only while holding the shared lock", code="unsafe_lock_path")
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=active_lock.directory_fd)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ContractError("The Slopo cache marker cannot be opened safely", code="unsafe_output_path") from error
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > MAX_ARTIFACT_BYTES:
            raise ContractError("The Slopo cache marker must be a separate bounded file", code="unsafe_output_path")
        with os.fdopen(fd, "rb") as stream:
            raw = stream.read(MAX_ARTIFACT_BYTES + 1)
        fd = -1
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ContractError("The Slopo cache marker exceeds the 4 MiB limit", code="unsafe_output_path")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _validated_cached_file_digests(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, dict):
        return None
    validated: dict[str, str] = {}
    for k, v in raw.items():
        try:
            path = _require_path(k, "cached file_digests path")
            digest = _require_sha256(v, "cached file_digests digest", prefixed=False)
        except ContractError:
            return None
        validated[path] = digest
    return validated


def _invalidate_changed_db_paths(database: Path, changed_source_paths: list[str]) -> None:
    if not changed_source_paths or not database.exists():
        return
    try:
        with sqlite3.connect(database) as connection:
            connection.executemany(
                "UPDATE files SET mtime = ? WHERE path = ?",
                [(INDEX_MTIME_SENTINEL, path) for path in changed_source_paths],
            )
    except sqlite3.Error as error:
        raise ContractError(
            f"Could not invalidate changed paths in the Slopo database: {database}",
            code="slopo_index_invalid",
        ) from error


def _prepare_index_cache(
    database: Path,
    marker: Path,
    *,
    profile_fingerprint: str,
    slopo_revision: str,
    source_file_digests: dict[str, str],
) -> tuple[bool, list[str]]:
    """Prepare the SQLite index cache safely.

    Always unlinks `marker` BEFORE the first SQLite mutation so any mid-run failure forces a clean
    cold rebuild on the next run. On a warm hit, resets `mtime = -1.0` ONLY for source_dir-relative
    paths whose SHA-256 content digest changed since the last completed run.
    """
    expected_fp = _require_sha256(profile_fingerprint, "Slopo cache profile_fingerprint", prefixed=True)
    expected_rev = _require_git_revision(slopo_revision, "Slopo cache slopo_revision")
    cached = _read_index_cache_marker(marker)
    cached_digests = _validated_cached_file_digests(cached.get("file_digests")) if cached is not None else None
    warm = (
        cached is not None
        and cached.get("schema_version") == SCHEMA_VERSION
        and cached.get("profile_fingerprint") == expected_fp
        and cached.get("slopo_revision") == expected_rev
        and cached_digests is not None
        and database.is_file()
        and not database.is_symlink()
    )
    # Unlink marker BEFORE any SQLite mutation so interrupted/failed runs always rebuild cold.
    _remove_locked_local_file(marker)
    if not warm:
        for suffix in ("", "-wal", "-shm", "-journal"):
            _remove_locked_local_file(database.with_name(f"{database.name}{suffix}"))
        return False, sorted(source_file_digests)

    assert cached_digests is not None
    changed = sorted(p for p, digest in source_file_digests.items() if cached_digests.get(p) != digest)
    if changed:
        _invalidate_changed_db_paths(database, changed)
    return True, changed


def _write_index_cache_marker(
    marker: Path,
    *,
    profile_fingerprint: str,
    slopo_revision: str,
    source_file_digests: dict[str, str],
) -> None:
    content = {
        "schema_version": SCHEMA_VERSION,
        "profile_fingerprint": _require_sha256(profile_fingerprint, "Slopo cache profile_fingerprint", prefixed=True),
        "slopo_revision": _require_git_revision(slopo_revision, "Slopo cache slopo_revision"),
        "file_digests": {p: source_file_digests[p] for p in sorted(source_file_digests)},
    }
    encoded = (json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(encoded) > MAX_ARTIFACT_BYTES:
        raise ContractError("The Slopo cache marker exceeds the 4 MiB limit", code="unsafe_output_path")
    _write_atomic(marker, encoded)


def _verify_index_completeness(
    database: Path,
    source_directory: Path,
    expected_paths: set[str],
    index_output: str,
    *,
    required_reindexed_count: int = 0,
) -> None:
    if "Skipping " in index_output:
        raise ContractError(
            "The pinned Slopo parser skipped a source file; details are available only in the local log",
            code="slopo_parser_skipped",
        )
    summary = INDEX_SUMMARY_PATTERN.search(index_output)
    if summary is None:
        raise ContractError("Slopo index did not confirm a completed result", code="slopo_index_incomplete")
    indexed_files = int(summary.group("files"))
    unchanged_files = int(summary.group("unchanged"))
    if indexed_files + unchanged_files != len(expected_paths) or indexed_files < required_reindexed_count:
        raise ContractError("Slopo index did not cover the full analysis scope", code="slopo_index_incomplete")
    try:
        with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
            rows = connection.execute("SELECT path, mtime FROM files ORDER BY path").fetchall()
    except sqlite3.Error as error:
        raise ContractError(
            f"The Slopo database does not contain a verifiable file index: {database}", code="slopo_index_invalid"
        ) from error
    indexed_mtimes = {_require_path(path, "Slopo DB file path"): mtime for path, mtime in rows}
    if len(indexed_mtimes) != len(rows):
        raise ContractError("The Slopo index contains duplicate file paths", code="slopo_index_invalid")
    missing = expected_paths - set(indexed_mtimes)
    extra = set(indexed_mtimes) - expected_paths
    if missing and not extra:
        raise ContractError(
            f"The Slopo index does not contain every analysis-scope file: missing_count={len(missing)}",
            code="slopo_index_incomplete",
        )
    if missing or extra:
        raise ContractError(
            f"The Slopo index differs from the analysis scope: missing_count={len(missing)}, extra_count={len(extra)}",
            code="slopo_index_scope_mismatch",
        )
    stale_count = sum(indexed_mtimes[p] != (source_directory / p).stat().st_mtime for p in expected_paths)
    if stale_count:
        raise ContractError(f"The Slopo index contains stale entries: stale_count={stale_count}", code="slopo_index_stale")


def _reset_report_directory(report_directory: Path) -> None:
    report_directory.mkdir(parents=True, exist_ok=True)
    for cluster_path in report_directory.glob("cluster-*.md"):
        if cluster_path.is_file():
            cluster_path.unlink()
    (report_directory / "index.md").unlink(missing_ok=True)


def _finalize_report(
    report_directory: Path,
    command_output: str,
    *,
    empty_outcomes: tuple[str, ...],
    error_code: str,
    command_label: str,
) -> int:
    index_path = report_directory / "index.md"
    cluster_paths = list(report_directory.glob("cluster-*.md"))
    report_count = command_output.count("Report written to ")
    empty_count = sum(command_output.count(outcome) for outcome in empty_outcomes)
    if report_count + empty_count != 1:
        raise ContractError(f"Slopo {command_label} returned an ambiguous or incomplete outcome", code=error_code)
    if report_count == 1:
        if not index_path.is_file() or not cluster_paths or any(not p.is_file() for p in cluster_paths):
            raise ContractError(f"Slopo {command_label} reported output but did not finish writing it", code=error_code)
        try:
            index_text = index_path.read_text(encoding="utf-8")
        except OSError as error:
            raise ContractError("The Slopo report index is unavailable for validation", code=error_code) from error
        referenced = REPORT_INDEX_CLUSTER_PATTERN.findall(index_text)
        actual = {p.name for p in cluster_paths}
        if not referenced or len(referenced) != len(set(referenced)) or set(referenced) != actual:
            raise ContractError("The Slopo report index differs from the cluster-file set", code=error_code)
        return len(cluster_paths)
    if index_path.exists() or cluster_paths:
        raise ContractError(f"An empty Slopo {command_label} result contains inconsistent report files", code=error_code)
    index_path.write_text("# Slopo report\n\nNo similar code found.\n", encoding="utf-8")
    return 0


def _finalize_analyze_report(report_directory: Path, command_output: str) -> None:
    _finalize_report(
        report_directory,
        command_output,
        empty_outcomes=EMPTY_ANALYZE_OUTCOMES,
        error_code="slopo_analyze_incomplete",
        command_label="analyze",
    )


def _run_native_slopo(
    slopo_source: Path,
    repository_root: Path,
    config_path: Path,
    command: str,
    stage: str,
    log_path: Path,
    timeout_seconds: int,
    ollama_url: str,
    extra_args: list[str] | None = None,
) -> tuple[dict[str, Any], str]:
    _assert_active_local_root()
    arguments = [
        "uv",
        "run",
        "--offline",
        "--locked",
        "--project",
        str(slopo_source),
        "slopo",
        "--config",
        str(config_path),
        command,
        *(extra_args or []),
    ]
    log_path.parent.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["OLLAMA_API_BASE"] = ollama_url
    result = _run_bounded_process(
        arguments,
        cwd=repository_root,
        timeout_seconds=timeout_seconds,
        max_output_bytes=MAX_NATIVE_COMMAND_OUTPUT_BYTES,
        environment=environment,
    )
    _assert_active_local_root()
    try:
        relative_log = log_path.resolve().relative_to(repository_root.resolve()).as_posix()
    except ValueError:
        relative_log = str(log_path.resolve())
    evidence = {
        "command": stage,
        "exit_code": result.returncode,
        "output_digest": result.output_digest,
        "log_path": relative_log,
    }
    _append_private_file(log_path, f"\n[{stage}]\n".encode() + result.output)
    if result.overflow:
        raise ContractError(
            f"Slopo {stage} output exceeded the pinned limit; details are restricted to the local log",
            code="slopo_output_too_large",
            evidence=evidence,
        )
    if result.timed_out:
        raise ContractError(
            f"Slopo {stage} exceeded the pinned time limit of {timeout_seconds} seconds",
            code="slopo_execution_timeout",
            evidence=evidence,
        )
    if result.launch_failed:
        raise ContractError(
            f"Could not launch the native Slopo {stage} command",
            code="slopo_execution_failed",
            evidence=evidence,
        )
    if result.returncode != 0:
        raise ContractError(
            f"The native Slopo {stage} command failed; details are available only in the local log",
            code="slopo_execution_failed",
            evidence=evidence,
        )
    return evidence, result.output.decode("utf-8", errors="replace")


def _sync_index_and_embed(args: argparse.Namespace) -> _SyncContext:
    repository_root = args.toolchain.resolve().parent.parent
    local_root = repository_root / ".slopo" / "local"
    _secure_local_artifacts(local_root)
    preflight, slopo_source, ollama_url, toolchain = _preflight(args)
    artifacts = _profile_artifacts(repository_root, args.main_config, args.loose_config)
    expected_paths, repo_scope_paths = _pinned_repository_scope_paths(
        slopo_source,
        repository_root,
        artifacts["source_dir"],
        args.main_config,
        args.loose_config,
        _require_positive_int(
            toolchain["runtime"].get("scope_probe_timeout_seconds"), "toolchain.runtime.scope_probe_timeout_seconds"
        ),
    )
    source_before, source_file_digests = _source_metadata_with_digests(
        repository_root, repo_scope_paths, artifacts["source_dir"]
    )
    log_path = local_root / f"{_profile_name()}-slopo.log"
    cache_marker = artifacts["database"].with_name(f"{artifacts['database'].name}.cache.json")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    _write_atomic(log_path, b"")
    native_commands: list[dict[str, Any]] = []

    def run_native(config: Path, command: str, stage: str, extra_args: list[str] | None = None) -> str:
        evidence, output = _run_native_slopo(
            slopo_source,
            repository_root,
            config,
            command,
            stage,
            log_path,
            _native_timeout(toolchain, command),
            ollama_url,
            extra_args=extra_args,
        )
        native_commands.append(evidence)
        return output

    _warm, changed_paths = _prepare_index_cache(
        artifacts["database"],
        cache_marker,
        profile_fingerprint=preflight["profile_fingerprint"],
        slopo_revision=preflight["slopo_revision"],
        source_file_digests=source_file_digests,
    )
    index_output = run_native(args.main_config, "index", "main:index", None)
    _verify_index_completeness(
        artifacts["database"],
        artifacts["source_dir"],
        expected_paths,
        index_output,
        required_reindexed_count=len(changed_paths),
    )
    run_native(args.main_config, "embed", "main:embed", None)
    return _SyncContext(
        repository_root=repository_root,
        preflight=preflight,
        artifacts=artifacts,
        source_before=source_before,
        source_file_digests=source_file_digests,
        repo_scope_paths=repo_scope_paths,
        local_root=local_root,
        cache_marker=cache_marker,
        native_commands=native_commands,
        run_native=run_native,
    )


def _scan_current(args: argparse.Namespace) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    ctx = _sync_index_and_embed(args)
    _reset_report_directory(ctx.artifacts["main_report"])
    main_output = ctx.run_native(args.main_config, "analyze", "main:analyze", None)
    _finalize_analyze_report(ctx.artifacts["main_report"], main_output)
    _reset_report_directory(ctx.artifacts["loose_report"])
    loose_output = ctx.run_native(args.loose_config, "analyze", "loose:analyze", None)
    _finalize_analyze_report(ctx.artifacts["loose_report"], loose_output)

    _collect_manifest(
        db=ctx.artifacts["database"],
        main_report=ctx.artifacts["main_report"],
        loose_report=ctx.artifacts["loose_report"],
        profile_fingerprint=ctx.preflight["profile_fingerprint"],
        repository_root=ctx.repository_root,
        source_directory=ctx.artifacts["source_dir"],
        output=args.manifest,
    )
    _secure_local_artifacts(ctx.local_root)
    current = _normalize_document(_load_json(args.manifest, "manifest"), accepted=False, label="manifest")
    if _source_identity(ctx.source_before) != _source_identity(current):
        raise ContractError("The source tree changed during Slopo analysis", code="source_changed_during_scan")
    _write_index_cache_marker(
        ctx.cache_marker,
        profile_fingerprint=ctx.preflight["profile_fingerprint"],
        slopo_revision=ctx.preflight["slopo_revision"],
        source_file_digests=ctx.source_file_digests,
    )
    return current, ctx.native_commands


def _run_snapshot(args: argparse.Namespace) -> int:
    _validate_scan_outputs(args, include_registry=False)
    current, native_commands = _scan_current(args)
    result = _bounded_result("snapshot", [], current["profile_fingerprint"])
    _attach_source_metadata(result, current)
    result["native_commands"] = native_commands
    result["cluster_count"] = len(current["clusters"])
    result["exact_cluster_count"] = sum(c["kind"] == "exact" for c in current["clusters"])
    result["semantic_cluster_count"] = sum(c["kind"] == "semantic" for c in current["clusters"])
    content = _encode_result(result)
    _write_atomic(args.evidence, content)
    sys.stdout.buffer.write(content)
    return 0


def _run_gate(args: argparse.Namespace) -> int:
    repository_root = _validate_scan_outputs(args, include_registry=True)
    _secure_local_artifacts(repository_root / ".slopo" / "local")
    accepted = _normalize_document(_load_json(args.registry, "registry"), accepted=True, label="registry")
    _toolchain, pinned_profile = _validated_toolchain(args.toolchain, args.main_config, args.loose_config)
    if accepted["profile_fingerprint"] != pinned_profile:
        raise ContractError(
            "The working registry profile does not match the pinned analysis profile", code="stale_profile"
        )
    current, native_commands = _scan_current(args)
    _result, content, return_code = _comparison_evidence(current, accepted, native_commands=native_commands)
    _write_atomic(args.evidence, content)
    sys.stdout.buffer.write(content)
    return return_code


def _validated_git_ref(repository_root: Path, raw_ref: str) -> str:
    ref = _require_string(raw_ref, "--base", max_length=200)
    if ref.startswith("-"):
        raise ContractError("--base must not start with '-'", code="invalid_base_ref")
    try:
        _run_process(["git", "-C", str(repository_root), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])
    except ContractError as error:
        raise ContractError(f"--base does not resolve to a Git commit: {ref}", code="invalid_base_ref") from error
    return ref


def _run_review(args: argparse.Namespace) -> int:
    repository_root = cast(Path, args.toolchain).resolve().parent.parent
    base_ref = _validated_git_ref(repository_root, args.base)
    ctx = _sync_index_and_embed(args)

    _reset_report_directory(ctx.artifacts["main_report"])
    review_output = ctx.run_native(args.main_config, "review", "main:review", ["--base", base_ref])
    cluster_count = _finalize_report(
        ctx.artifacts["main_report"],
        review_output,
        empty_outcomes=EMPTY_REVIEW_OUTCOMES,
        error_code="slopo_review_incomplete",
        command_label="review",
    )
    _secure_local_artifacts(ctx.local_root)
    source_after = _source_metadata(ctx.repository_root, ctx.repo_scope_paths)
    if _source_identity(ctx.source_before) != _source_identity(source_after):
        raise ContractError("The source tree changed during Slopo review", code="source_changed_during_scan")
    _write_index_cache_marker(
        ctx.cache_marker,
        profile_fingerprint=ctx.preflight["profile_fingerprint"],
        slopo_revision=ctx.preflight["slopo_revision"],
        source_file_digests=ctx.source_file_digests,
    )
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": "reviewed",
        "profile_fingerprint": ctx.preflight["profile_fingerprint"],
        "base_ref": base_ref,
        "cluster_count": cluster_count,
        "report_dir": ctx.artifacts["main_report"].resolve().relative_to(ctx.repository_root.resolve()).as_posix(),
        "native_commands": ctx.native_commands,
    }
    _attach_source_metadata(result, source_after)
    sys.stdout.buffer.write(_encode_result(result))
    return 0


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def _add_toolchain_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--toolchain", type=Path, required=True)
    parser.add_argument("--main-config", type=Path, required=True)
    parser.add_argument("--loose-config", type=Path, required=True)
    parser.add_argument("--slopo-source", type=Path)
    parser.add_argument("--ollama-url")


def _add_scan_arguments(parser: argparse.ArgumentParser) -> None:
    _add_toolchain_arguments(parser)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Versioned Slopo semantic-duplication ratchet.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_p = subparsers.add_parser(
        "check", help="Compare the current manifest with the accepted registry without changing the baseline."
    )
    check_p.add_argument("--manifest", type=Path, required=True)
    check_p.add_argument("--registry", type=Path, required=True)
    check_p.add_argument("--evidence", type=Path)
    check_p.set_defaults(handler=_run_check)

    update_p = subparsers.add_parser(
        "update-baseline",
        help="Explicitly replace the registry with a fully classified proposal for the current manifest.",
    )
    update_p.add_argument("--manifest", type=Path, required=True)
    update_p.add_argument("--proposal", type=Path, required=True)
    update_p.add_argument("--registry", type=Path, required=True)
    update_p.add_argument("--repository-root", type=Path, required=True)
    update_p.add_argument("--confirm-profile", required=True)
    update_p.set_defaults(handler=_run_update_baseline)

    proposal_p = subparsers.add_parser(
        "propose-baseline", help="Prepare a separate proposal; new and changed clusters remain unclassified."
    )
    proposal_p.add_argument("--repository-root", type=Path, required=True)
    proposal_p.add_argument("--manifest", type=Path, required=True)
    proposal_p.add_argument("--registry", type=Path)
    proposal_p.add_argument("--output", type=Path, required=True)
    proposal_p.add_argument("--replace", action="store_true")
    proposal_p.set_defaults(handler=_run_propose_baseline)

    collect_p = subparsers.add_parser(
        "collect-manifest", help="Collect stable fingerprints from the Slopo database and Markdown reports."
    )
    collect_p.add_argument("--db", type=Path, required=True)
    collect_p.add_argument("--main-report", type=Path, required=True)
    collect_p.add_argument("--loose-report", type=Path, required=True)
    collect_p.add_argument("--profile-fingerprint", required=True)
    collect_p.add_argument("--repository-root", type=Path, required=True)
    collect_p.add_argument("--source-directory", type=Path, required=True)
    collect_p.add_argument("--output", type=Path, required=True)
    collect_p.set_defaults(handler=_run_collect_manifest)

    preflight_p = subparsers.add_parser(
        "preflight", help="Verify the pinned profile, local model, and Slopo execution without network access."
    )
    _add_toolchain_arguments(preflight_p)
    preflight_p.set_defaults(handler=_run_preflight)

    snapshot_p = subparsers.add_parser(
        "snapshot", help="Capture the current Slopo analysis without reading or changing the accepted-similarity registry."
    )
    _add_scan_arguments(snapshot_p)
    snapshot_p.set_defaults(handler=_run_snapshot)

    gate_p = subparsers.add_parser(
        "gate", help="Run the pinned Slopo analysis and compare it with the versioned registry without changing it."
    )
    _add_scan_arguments(gate_p)
    gate_p.add_argument("--registry", type=Path, required=True)
    gate_p.set_defaults(handler=_run_gate)

    review_p = subparsers.add_parser(
        "review", help="Run incremental Slopo review against Git changes using the persistent local embedding cache."
    )
    _add_toolchain_arguments(review_p)
    review_p.add_argument("--base", default="HEAD")
    review_p.set_defaults(handler=_run_review)
    return parser


def _prevalidate_locked_command(args: argparse.Namespace) -> Path | None:
    if args.command == "snapshot":
        return _validate_scan_outputs(args, include_registry=False, trust_evidence=False)
    if args.command == "gate":
        return _validate_scan_outputs(args, include_registry=True, trust_evidence=False)
    if args.command == "review":
        repository_root = cast(Path, args.toolchain).resolve().parent.parent
        _profile_artifacts(repository_root, args.main_config, args.loose_config)
        return repository_root
    if args.command == "propose-baseline":
        return _validate_proposal_output(args)
    if args.command == "update-baseline":
        return _validate_update_paths(args)
    return None


def _contract_error_result(args: argparse.Namespace, error: ContractError) -> int:
    finding = {"code": error.code, "message": str(error), **error.evidence}
    content = _encode_result(_bounded_result("error", [finding], None))
    evidence_path = getattr(args, "evidence", None)
    if isinstance(evidence_path, Path) and getattr(args, "_trusted_evidence", False):
        _write_atomic(evidence_path, content)
    sys.stdout.buffer.write(content)
    return 2


def main() -> int:
    os.umask(0o077)
    args = _parser().parse_args()
    try:
        profile = _command_profile(args)
    except ContractError as error:
        return _contract_error_result(args, error)
    profile_token = _ACTIVE_PROFILE.set(profile)
    try:
        try:
            repository_root = _prevalidate_locked_command(args)
        except ContractError as error:
            return _contract_error_result(args, error)
        handler = cast(Callable[[argparse.Namespace], int], args.handler)
        if repository_root is None:
            try:
                return handler(args)
            except ContractError as error:
                return _contract_error_result(args, error)
        try:
            with _exclusive_local_lock(repository_root):
                return handler(args)
        except ContractError as error:
            return _contract_error_result(args, error)
    finally:
        _ACTIVE_PROFILE.reset(profile_token)


if __name__ == "__main__":
    raise SystemExit(main())
