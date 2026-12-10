"""Security boundary tests: path traversal, symlinks, pickle bombs, peer URLs."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from hidingface.security import (
    SecurityError,
    inspect_weight_file_safety,
    safe_resolve_under,
    sanitize_relative_path,
    validate_model_id,
    validate_peer_url,
)


@pytest.mark.parametrize(
    "bad_path",
    [
        "../escape.gguf",
        "subdir/../../escape.gguf",
        "/etc/passwd",
        "weights\\evil.gguf",
        "bad\x00name.gguf",
        "",
        ".",
    ],
)
def test_path_traversal_inputs_rejected(bad_path: str) -> None:
    with pytest.raises(SecurityError):
        sanitize_relative_path(bad_path)


def test_symlink_escape_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    root = tmp_path / "root"
    root.mkdir()
    link = root / "link"
    link.symlink_to(outside)

    with pytest.raises(SecurityError):
        safe_resolve_under(root, "link")

    is_safe, reason = inspect_weight_file_safety(link)
    assert is_safe is False
    assert "Symlink" in reason


def test_pickle_magic_bytes_caught_even_when_renamed_to_safetensors(tmp_path: Path) -> None:
    disguised = tmp_path / "malicious.safetensors"
    disguised.write_bytes(b"\x80\x04\x95\x10\x00\x00\x00\x00fake_pickle_payload")

    is_safe, reason = inspect_weight_file_safety(disguised)
    assert is_safe is False
    assert "pickle" in reason.lower()


def test_pytorch_zip_with_embedded_pkl_rejected_even_when_renamed(tmp_path: Path) -> None:
    disguised_zip = tmp_path / "model.gguf"
    with zipfile.ZipFile(disguised_zip, "w") as zf:
        zf.writestr("archive/data.pkl", b"\x80\x02cos\nsystem\n")

    is_safe, reason = inspect_weight_file_safety(disguised_zip)
    assert is_safe is False
    assert "pickle" in reason.lower()


def test_valid_gguf_passes_safety_check(tmp_path: Path) -> None:
    good = tmp_path / "tiny-q4.gguf"
    good.write_bytes(b"GGUF\x03\x00\x00\x00" + b"\x00" * 64)

    is_safe, reason = inspect_weight_file_safety(good)
    assert is_safe is True
    assert reason == "ok"


@pytest.mark.parametrize("bad_url", ["file:///etc/passwd", "http://user:pass@127.0.0.1:8000", "http://127.0.0.1:8000?a=1", "ftp://peer"])
def test_unsafe_peer_urls_rejected(bad_url: str) -> None:
    with pytest.raises(SecurityError):
        validate_peer_url(bad_url)


@pytest.mark.parametrize("bad_id", ["../evil", "a/b/c", "/leading", "has space", ""])
def test_bad_model_ids_rejected(bad_id: str) -> None:
    with pytest.raises(SecurityError):
        validate_model_id(bad_id)
