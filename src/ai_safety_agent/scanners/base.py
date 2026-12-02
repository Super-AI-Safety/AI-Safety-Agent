"""Scanner interface and shared helpers."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

from ..audit import AuditLog
from ..engagement import ScopeError, ScopeGuard, Target
from ..models import Finding

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
    ".pytest_cache", "dist", "build", ".tox", ".idea", ".vscode", "site-packages",
    ".ai-safety-agent",
}
MAX_FILE_BYTES = 1_000_000


@dataclass
class ScanContext:
    guard: ScopeGuard
    audit: AuditLog
    clients: dict[str, Any] = field(default_factory=dict)  # target_id -> ModelClient


class Scanner(ABC):
    name: str = "base"
    target_types: frozenset[str] = frozenset()

    def applies_to(self, target: Target) -> bool:
        return target.type in self.target_types

    @abstractmethod
    def scan(self, target: Target, ctx: ScanContext) -> Iterable[Finding]:
        ...


def iter_files(guard: ScopeGuard, target: Target, suffixes: set[str] | None = None,
               names: set[str] | None = None) -> Iterator[tuple[str, Path]]:
    """Yield (relative_path, absolute_path) for in-scope files.

    Symlinks are followed only if they resolve inside the target root;
    excluded globs, vendored and build directories are skipped.
    """
    assert target.path is not None
    root = target.path
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            abs_path = Path(dirpath) / fn
            rel = abs_path.relative_to(root).as_posix()
            if guard.is_excluded(target.id, rel):
                continue
            match_suffix = suffixes is not None and abs_path.suffix.lower() in suffixes
            match_name = names is not None and fn.lower() in names
            if (suffixes is not None or names is not None) and not (match_suffix or match_name):
                continue
            try:
                resolved = guard.resolve_path(target.id, rel)
            except ScopeError:
                continue  # symlink pointing outside scope
            try:
                if resolved.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield rel, resolved


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return "****"
    return f"{secret[:4]}…{secret[-2:]} (len={len(secret)})"
