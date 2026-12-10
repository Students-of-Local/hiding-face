"""Security guards for Hiding Face.

Fail-closed validation for paths, weight formats (blocking pickle code-execution
payloads by default), peer URLs, model IDs, and zero-PII enforcement.
"""

from __future__ import annotations

import hmac
import ipaddress
import re
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

MODEL_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}(/[a-zA-Z0-9][a-zA-Z0-9._-]{0,63})?$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
DIGEST_HEX_RE = re.compile(r"^[a-f0-9]{64}([a-f0-9]{64})?$")

# Cloud instance metadata SSRF targets that peers must never redirect clients to
BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "100.100.100.200",
    }
)

# Pickle protocol headers (protocols 2..5 start with 0x80 followed by protocol byte 0x02..0x05)
PICKLE_MAGIC_PREFIXES = (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")

DEFAULT_BLOCKED_EXTENSIONS = frozenset(
    {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib", ".dill", ".exe", ".sh", ".so", ".dll"}
)

DEFAULT_SAFE_EXTENSIONS = frozenset(
    {".gguf", ".safetensors", ".onnx", ".json", ".txt", ".md", ".model", ".tiktoken", ".vocab", ".merges"}
)


class SecurityError(ValueError):
    """Raised when an input violates a security boundary."""


def validate_model_id(model_id: str) -> str:
    cleaned = model_id.strip()
    if not cleaned or not MODEL_ID_RE.match(cleaned) or ".." in cleaned:
        raise SecurityError(
            f"Model identifier rejected: '{model_id}' must match 'owner/name' or 'name' using ASCII alphanumerics, dots, hyphens, or underscores."
        )
    return cleaned


def validate_sha256(digest: str) -> str:
    cleaned = digest.strip().lower()
    if not SHA256_RE.match(cleaned):
        raise SecurityError("SHA-256 digest rejected: expected 64 lowercase hexadecimal characters.")
    return cleaned


def validate_digest_hex(digest: str) -> str:
    """Validate a 256-bit (64-char) or 512-bit post-quantum (128-char) lowercase hex digest."""
    cleaned = digest.strip().lower()
    if not DIGEST_HEX_RE.match(cleaned):
        raise SecurityError(
            "Digest rejected: expected 64 (256-bit) or 128 (512-bit) lowercase hexadecimal characters."
        )
    return cleaned


def sanitize_relative_path(raw_path: str) -> str:
    """Validate and normalize a manifest file path to prevent path traversal."""
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise SecurityError(f"Manifest path rejected: '{raw_path}' contains null bytes or backslashes.")
    p = PurePosixPath(raw_path)
    if p.is_absolute():
        raise SecurityError(f"Manifest path rejected: absolute path '{raw_path}' is forbidden.")
    parts = p.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise SecurityError(f"Manifest path rejected: path traversal component in '{raw_path}'.")
    return "/".join(parts)


def safe_resolve_under(base_dir: Path, relative_path: str) -> Path:
    """Resolve a sanitized relative path strictly inside base_dir without symlink escape."""
    clean_rel = sanitize_relative_path(relative_path)
    base_resolved = base_dir.resolve()
    target = (base_resolved / clean_rel).resolve()
    if target != base_resolved and base_resolved not in target.parents:
        raise SecurityError(f"Destination path rejected: '{relative_path}' escapes root directory.")
    # Ensure no intermediate existing component is a symlink
    cursor = base_resolved
    for part in PurePosixPath(clean_rel).parts:
        cursor = cursor / part
        if cursor.exists() and cursor.is_symlink():
            raise SecurityError(f"Destination path rejected: symlink component at '{cursor.name}'.")
    return target


def inspect_weight_file_safety(
    file_path: Path,
    allowed_extensions: frozenset[str] = DEFAULT_SAFE_EXTENSIONS,
    blocked_extensions: frozenset[str] = DEFAULT_BLOCKED_EXTENSIONS,
) -> tuple[bool, str]:
    """Inspect a file by both extension and magic bytes to reject pickle bombs.

    Returns (is_safe, reason).
    """
    if file_path.is_symlink():
        return False, f"Symlink '{file_path.name}' is rejected to prevent archive escape."

    ext = file_path.suffix.lower()
    if ext in blocked_extensions:
        return False, f"Unsafe weight format '{ext}' can execute arbitrary code on load (use .gguf, .safetensors, or .onnx)."

    if allowed_extensions and ext not in allowed_extensions:
        return False, f"Extension '{ext or '<none>'}' is not in the active policy allowlist."

    try:
        with file_path.open("rb") as fh:
            head = fh.read(64)
    except OSError as exc:
        return False, f"Could not inspect file header: {exc}"

    if any(head.startswith(magic) for magic in PICKLE_MAGIC_PREFIXES):
        return False, f"File '{file_path.name}' starts with a Python pickle header (arbitrary code execution risk)."

    # PyTorch zip checkpoints embed data.pkl inside a ZIP archive even if renamed
    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = [n.lower() for n in zf.namelist()]
                if any(n.endswith(".pkl") or n.endswith("data.pkl") for n in names):
                    return False, f"File '{file_path.name}' is a ZIP archive containing a pickle payload."
        except zipfile.BadZipFile:
            pass

    return True, "ok"


def _is_forbidden_metadata_host(host_lower: str) -> bool:
    if host_lower in BLOCKED_METADATA_HOSTS or host_lower.startswith("169.254."):
        return True
    # Reject integer/hex/octal obfuscated IPv4 literals (e.g. 2852039166 or 0xa9fea9fe)
    if re.fullmatch(r"(0x[0-9a-f]+|0[0-7]+|[0-9]+)", host_lower):
        try:
            num = int(host_lower, 0)
            if 0 <= num <= 0xFFFFFFFF:
                ip4 = ipaddress.IPv4Address(num)
                if ip4.is_link_local or ip4.is_unspecified:
                    return True
        except ValueError:
            pass
        # Any bare numeric/hex IP literal is blocked as an SSRF obfuscation vector
        return True
    # Reject IPv4-mapped IPv6 or link-local IPv6 (e.g. ::ffff:169.254.169.254, fe80::...)
    try:
        ip_obj = ipaddress.ip_address(host_lower)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            if ip_obj.ipv4_mapped.is_link_local or ip_obj.ipv4_mapped.is_unspecified:
                return True
        if ip_obj.is_link_local or ip_obj.is_unspecified:
            return True
    except ValueError:
        pass
    return False


def validate_peer_url(url: str) -> str:
    """Validate peer base URL scheme and host (http/https only, no credentials or metadata SSRF)."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SecurityError(f"Peer URL rejected: scheme '{parsed.scheme}' must be http or https.")
    if not parsed.hostname:
        raise SecurityError(f"Peer URL rejected: missing host in '{url}'.")
    host_lower = parsed.hostname.lower().strip("[]")
    if _is_forbidden_metadata_host(host_lower):
        raise SecurityError(f"Peer URL rejected: link-local or obfuscated metadata host '{parsed.hostname}' is forbidden (SSRF guard).")
    if parsed.username or parsed.password:
        raise SecurityError("Peer URL rejected: embedded credentials are forbidden.")
    if parsed.query or parsed.fragment:
        raise SecurityError("Peer URL rejected: query strings and fragments are forbidden on peer base URLs.")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
