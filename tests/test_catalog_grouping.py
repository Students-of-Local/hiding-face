"""Tests for standardized verified model auto-grouping (quants & LoRAs) and
custom-model untrusted sectioning until peer verification trust improves.
"""

from __future__ import annotations

import asyncio
import json
import struct
from pathlib import Path

import pytest

from hidingface import (
    KeyPair,
    ModelMetadata,
    ModelStore,
    ModelTrustRegistry,
    ModelTrustTier,
    SwarmNode,
    auto_group_manifests,
    create_model_verification_attestation,
    detect_quant_tag,
    load_policy,
)
from hidingface.cli import main as cli_main
from hidingface.swarm import _http_get


def _pack_gguf(store: ModelStore, tmp_path: Path, filename: str, model_id: str, params_b: float):
    f = tmp_path / filename
    f.write_bytes(struct.pack("<4sIQQ", b"GGUF", 3, 1, 0) + filename.encode("utf-8") + b"\x00" * 2048)
    return store.pack_model(
        f,
        ModelMetadata(model_id=model_id, version="1.0.0", license="Apache-2.0", origin_country="US", parameters_billions=params_b),
        policy=load_policy("trace-act-hr11301"),
        signing_key=KeyPair.generate(),
    )


def test_auto_grouping_quants_and_custom_untrusted_promotion_lifecycle(tmp_path: Path, capsys) -> None:
    store = ModelStore(tmp_path / "store")
    trust = ModelTrustRegistry(store.state_dir / "model_trust.json")

    base = _pack_gguf(store, tmp_path, "courage-1.7b-f16.gguf", "courage/courage-1.7b-f16", 1.7)
    q4 = _pack_gguf(store, tmp_path, "courage-1.7b-q4_k_m.gguf", "courage/courage-1.7b-q4_k_m", 1.7)
    q8 = _pack_gguf(store, tmp_path, "courage-1.7b-q8_0.gguf", "courage/courage-1.7b-q8_0", 1.7)
    custom = _pack_gguf(store, tmp_path, "custom-finetune-q4_k_m.gguf", "user/custom-finetune-q4_k_m", 1.7)

    assert detect_quant_tag(base) == "F16"
    assert detect_quant_tag(q4) == "Q4_K_M"
    assert detect_quant_tag(q8) == "Q8_0"

    # Pin official standardized verified base + quants
    trust.pin_standardized_verified(base.merkle_root)
    trust.pin_standardized_verified(q4.merkle_root, base_model_merkle_root=base.merkle_root)
    trust.pin_standardized_verified(q8.merkle_root, base_model_merkle_root=base.merkle_root)
    # Register custom fine-tune -> sectioned into UNTRUSTED_CUSTOM with sandbox_required=True!
    rec_custom = trust.register_custom_model(custom.merkle_root)
    assert rec_custom.tier == ModelTrustTier.UNTRUSTED_CUSTOM
    assert rec_custom.sandbox_required is True

    grouped = auto_group_manifests(store.list_manifests(), trust)
    fam_map = {f["family_id"]: f for f in grouped["families"]}
    assert "courage/courage-1.7b" in fam_map
    assert len(fam_map["courage/courage-1.7b"]["variants"]) == 3
    assert len(grouped["sections"]["standardized_verified"]) == 3
    assert len(grouped["sections"]["untrusted_custom"]) == 1
    assert grouped["sections"]["untrusted_custom"][0]["model_id"] == "user/custom-finetune-q4_k_m"

    # A single verifier (even repeating twice) CANNOT solo-promote an untrusted custom model
    v1 = KeyPair.generate()
    att1 = create_model_verification_attestation(custom.merkle_root, "v1", v1, points_awarded=50)
    trust.record_attestation(att1)
    trust.record_attestation(att1)  # duplicate verifier ignored
    assert trust.get_record(custom.merkle_root).tier == ModelTrustTier.UNTRUSTED_CUSTOM

    # Two more independent verifiers push trust_score >= 100 with 3 distinct verifiers -> COMMUNITY_TRUSTED!
    v2 = KeyPair.generate()
    v3 = KeyPair.generate()
    trust.record_attestation(create_model_verification_attestation(custom.merkle_root, "v2", v2, points_awarded=35))
    rec_promoted = trust.record_attestation(create_model_verification_attestation(custom.merkle_root, "v3", v3, points_awarded=35))
    assert rec_promoted.trust_score == 120
    assert rec_promoted.tier == ModelTrustTier.COMMUNITY_TRUSTED
    assert rec_promoted.sandbox_required is False

    # Slashing immediately quarantines the model to score 0
    slashed = trust.slash_model(custom.merkle_root, "Covert beacon detected in audit")
    assert slashed.tier == ModelTrustTier.QUARANTINED_SLASHED
    assert slashed.trust_score == 0
    assert slashed.sandbox_required is True

    # CLI `hidf catalog show` + SwarmNode `/v1/catalog` work cleanly
    assert cli_main(["--data-dir", str(tmp_path / "store"), "catalog", "show"]) == 0
    cli_cat = json.loads(capsys.readouterr().out)
    assert len(cli_cat["sections"]["standardized_verified"]) == 3
    assert len(cli_cat["sections"]["quarantined_slashed"]) == 1

    async def _check_wire() -> None:
        node = SwarmNode(store=store, policy=load_policy("trace-act-hr11301"), host="127.0.0.1", port=0)
        url = await node.start()
        try:
            st, _, body = await _http_get(url, "/v1/catalog")
            assert st == 200
            wire_cat = json.loads(body)
            assert len(wire_cat["families"]) == 2
        finally:
            await node.stop()

    asyncio.run(_check_wire())
