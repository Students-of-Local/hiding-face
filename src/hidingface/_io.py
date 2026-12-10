"""Durable, crash-safe local I/O and RFC 9112 HTTP framing primitives.

Provides SQLite-style persistence guarantees for local state without external
dependencies:
- Atomic write-temp -> flush -> fsync -> os.replace for manifests and registries.
- Thread + POSIX fcntl.flock advisory locking for concurrent append-only ledgers.
- Strict RFC 9112 Transfer-Encoding: chunked decoder with hard byte caps so
  clients interoperate cleanly with Nginx, Caddy, Cloudflare, and HTTPS relays.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
from pathlib import Path
from typing import Any, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[Path, threading.Lock] = {}


def _get_thread_lock(path: Path) -> threading.Lock:
    resolved = path.resolve()
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(resolved)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[resolved] = lock
        return lock


@contextlib.contextmanager
def file_lock(target_path: Path) -> Iterator[None]:
    """Acquire both an in-process thread lock and a cross-process POSIX flock."""
    lock_path = target_path.with_name(f".{target_path.name}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    tlock = _get_thread_lock(lock_path)
    with tlock:
        with lock_path.open("a+", encoding="utf-8") as lfh:
            if fcntl is not None:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)


def atomic_write_bytes(dest: Path, data: bytes, mode: int | None = None) -> None:
    """Atomically write bytes with fsync before rename to prevent torn files."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with tmp.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def atomic_write_text(dest: Path, text: str, mode: int | None = None) -> None:
    atomic_write_bytes(dest, text.encode("utf-8"), mode=mode)


def append_jsonl_durable(path: Path, record: dict[str, Any]) -> None:
    """Append one canonical JSON line with flush + fsync (caller holds file_lock)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    line = (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")
    with path.open("ab") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


def decode_chunked_body(raw: bytes, max_bytes: int) -> bytes:
    """Strictly decode an RFC 9112 HTTP/1.1 Transfer-Encoding: chunked body."""
    out = bytearray()
    pos = 0
    total = len(raw)
    while True:
        crlf = raw.find(b"\r\n", pos)
        if crlf == -1:
            raise ValueError("Malformed chunked HTTP body: missing chunk-size CRLF.")
        size_line = raw[pos:crlf].split(b";", 1)[0].strip()
        if not size_line:
            raise ValueError("Malformed chunked HTTP body: empty chunk size.")
        try:
            chunk_len = int(size_line, 16)
        except ValueError as exc:
            raise ValueError("Malformed chunked HTTP body: non-hex chunk size.") from exc
        if chunk_len < 0:
            raise ValueError("Malformed chunked HTTP body: negative chunk size.")
        pos = crlf + 2
        if chunk_len == 0:
            break
        if len(out) + chunk_len > max_bytes:
            raise ValueError("Chunked HTTP body exceeds maximum safety cap.")
        if pos + chunk_len + 2 > total:
            raise ValueError("Truncated chunked HTTP body.")
        out.extend(raw[pos : pos + chunk_len])
        if raw[pos + chunk_len : pos + chunk_len + 2] != b"\r\n":
            raise ValueError("Malformed chunked HTTP body: missing trailing chunk CRLF.")
        pos += chunk_len + 2
    return bytes(out)
