"""End-to-end tests for CLI commands, public Python SDK, and local Web UI."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import pytest

import hidingface
from hidingface.cli import main as cli_main
from hidingface.store import ModelStore
from hidingface.ui import LocalConsoleServer


def test_cli_publish_inspect_verify_path_and_attest(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data_dir = tmp_path / "hf_home"
    weight = tmp_path / "demo.gguf"
    weight.write_bytes(b"GGUF\x03\x00\x00\x00" + b"\x00" * 16 + b"A" * 4096)

    rc = cli_main(
        [
            "--data-dir",
            str(data_dir),
            "publish",
            str(weight),
            "--id",
            "local/demo-3b",
            "--origin",
            "US",
            "--params",
            "3.0",
            "--sign",
        ]
    )
    assert rc == 0
    pub_out = json.loads(capsys.readouterr().out)
    assert pub_out["signed"] is True
    assert pub_out["compliance"]["tier"] == "open"

    rc = cli_main(["--data-dir", str(data_dir), "verify", "local/demo-3b"])
    assert rc == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["valid"] is True

    rc = cli_main(["--data-dir", str(data_dir), "path", "local/demo-3b"])
    assert rc == 0
    model_path = Path(capsys.readouterr().out.strip())
    assert (model_path / "demo.gguf").is_file()

    # Mint and verify dev zero-PII attestation token
    tok_file = tmp_path / "token.json"
    rc = cli_main(
        [
            "--data-dir",
            str(data_dir),
            "attest",
            "mint-dev",
            "--subject-handle",
            "dev-handle",
            "--out",
            str(tok_file),
        ]
    )
    assert rc == 0
    capsys.readouterr()

    rc = cli_main(["--data-dir", str(data_dir), "attest", "verify", str(tok_file)])
    assert rc == 0
    att_out = json.loads(capsys.readouterr().out)
    assert att_out["valid"] is True

    rc = cli_main(["donate", "--json"])
    assert rc == 0
    don_out = json.loads(capsys.readouterr().out)
    assert don_out["evm_address"] == "0x243eeB1ae280044bcAA675185f1907477dfFd6a5"


def test_sdk_publish_and_verify(tmp_path: Path) -> None:
    import struct
    weight = tmp_path / "sdk.safetensors"
    hdr = b'{"w":{"dtype":"F32","shape":[4],"data_offsets":[0,16]}}'
    weight.write_bytes(struct.pack("<Q", len(hdr)) + hdr + b"\x00" * 16)

    manifest = hidingface.publish(
        source_path=weight,
        model_id="sdk/test-1b",
        origin_country="US",
        parameters_billions=1.0,
        data_dir=tmp_path / "store",
        signing_key=hidingface.KeyPair.generate(),
    )
    ok, errors = hidingface.verify(manifest.merkle_root, data_dir=tmp_path / "store")
    assert ok is True
    assert errors == []


def test_local_ui_server_endpoints_and_loopback_guard(tmp_path: Path) -> None:
    store = ModelStore(tmp_path / "ui_store")
    with pytest.raises(ValueError, match="loopback"):
        LocalConsoleServer(store=store, host="0.0.0.0", port=0)

    server = LocalConsoleServer(store=store, host="127.0.0.1", port=0)
    url = server.start()
    try:
        with urllib.request.urlopen(f"{url}/") as resp:
            assert resp.status == 200
            assert resp.headers.get("X-Frame-Options") == "DENY"
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert resp.headers.get("Referrer-Policy") == "no-referrer"
            html = resp.read().decode("utf-8")
            assert "Hiding Face" in html
            assert "not affiliated with" in html.lower()
            assert "\u2014" not in html
            assert "\u2013" not in html

        with urllib.request.urlopen(f"{url}/api/overview") as resp:
            overview = json.loads(resp.read().decode("utf-8"))
            assert overview["receipt_chain"]["valid"] is True
            assert "trace-act-hr11301" in overview["available_policies"]

        req = urllib.request.Request(
            f"{url}/api/evaluate",
            data=json.dumps(
                {
                    "policy": "trace-act-hr11301",
                    "model_id": "lab/big-150b",
                    "origin_country": "US",
                    "parameters_billions": 150.0,
                    "categories": [],
                    "action": "download",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            decision = json.loads(resp.read().decode("utf-8"))
            assert decision["tier"] == "covered"
            assert decision["attestation_required"] is True

        qreq = urllib.request.Request(
            f"{url}/api/quote-preview",
            data=json.dumps(
                {
                    "recipient_address": "0x243eeB1ae280044bcAA675185f1907477dfFd6a5",
                    "asset": "USDC",
                    "chain_id": 8453,
                    "price_per_1k_tokens_atomic": 50000,
                    "max_tokens": 1000,
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(qreq) as resp:
            qout = json.loads(resp.read().decode("utf-8"))
            assert qout["amount_atomic"] == 50000
            assert qout["eip681_uri"].startswith("ethereum:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913@8453/transfer")
    finally:
        server.stop()
