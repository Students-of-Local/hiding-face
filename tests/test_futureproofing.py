"""Future-proofing, post-quantum cryptography, policy lattice, revocation,
capability negotiation, and cross-language conformance tests for Hiding Face v0.4.0.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from hidingface import (
    DEFAULT_USDC_CONTRACTS,
    HYBRID_PQ_SIG_ALG,
    PQ_SIG_ALG,
    AssuranceLevel,
    AttestationError,
    ComplianceAttestationToken,
    ComplianceDeniedError,
    ComplianceTier,
    EchoTestBackend,
    InferenceClient,
    InferenceNode,
    InferenceRequest,
    KeyPair,
    LocalEd25519IAP,
    ModelManifest,
    ModelMetadata,
    ModelStore,
    PolicySignatureError,
    PricingSchedule,
    RevocationList,
    SecurityError,
    SignedVoucherVerifier,
    SwarmClient,
    SwarmNode,
    TransferAction,
    TrustedIssuerRegistry,
    UnsupportedAlgorithmError,
    UnsupportedSchemaError,
    compose_policies,
    compute_merkle_root,
    create_blinded_commitment,
    create_signed_voucher_proof,
    evaluate_metadata,
    hash_hex,
    issue_invoice,
    load_policies,
    load_policy,
    load_signed_policy,
    post_quantum_native_available,
    register_signature_algorithm,
    sign_policy_dict,
    supported_hash_algorithms,
    supported_signature_algorithms,
    unregister_signature_algorithm,
    validate_schema_version,
    verify_attestation_token,
    verify_merkle_proof,
    verify_policy_signature,
)
from hidingface.cli import main as cli_main
from hidingface.crypto import generate_merkle_proof, sign_payload, verify_payload
from hidingface.payments import verify_invoice_signature
from hidingface.security import validate_peer_url


def test_crypto_agile_hashes_and_merkle_proofs() -> None:
    algs = supported_hash_algorithms()
    assert {"sha256", "sha512", "sha3_256", "sha3_512", "blake2b"}.issubset(set(algs))

    leaves = [hashlib.sha256(f"chunk-{i}".encode()).hexdigest() for i in range(5)]
    for alg in ("sha256", "sha3_256", "sha512", "sha3_512", "blake2b"):
        root = compute_merkle_root(leaves, hash_alg=alg)
        proof = generate_merkle_proof(leaves, 3, hash_alg=alg)
        assert verify_merkle_proof(leaves[3], proof, root, hash_alg=alg)
        assert not verify_merkle_proof(leaves[2], proof, root, hash_alg=alg)

    with pytest.raises(UnsupportedAlgorithmError):
        hash_hex(b"hello", hash_alg="md5")


def test_pluggable_signature_algorithm_and_fail_closed() -> None:
    alg_name = "demo-hmac-pq-test"

    def _sign(msg: bytes, priv_b64: str) -> str:
        secret = base64.b64decode(priv_b64)
        return base64.b64encode(hashlib.sha3_256(secret + msg).digest()).decode("ascii")

    def _verify(msg: bytes, sig_b64: str, pub_b64: str) -> bool:
        return _sign(msg, pub_b64) == sig_b64

    register_signature_algorithm(alg_name, _sign, _verify)
    try:
        assert alg_name in supported_signature_algorithms()
        secret_b64 = base64.b64encode(b"shared-test-key-32-bytes-minimum").decode("ascii")
        payload = {"hello": "world", "seq": 1}
        sig = sign_payload(payload, secret_b64, sig_alg=alg_name)
        assert verify_payload(payload, sig, secret_b64, sig_alg=alg_name)
        assert not verify_payload({"hello": "tampered", "seq": 1}, sig, secret_b64, sig_alg=alg_name)
    finally:
        assert unregister_signature_algorithm(alg_name) is True

    with pytest.raises(UnsupportedAlgorithmError):
        verify_payload({"a": 1}, "sig", "pub", sig_alg="unknown-future-alg")


@pytest.mark.skipif(not post_quantum_native_available(), reason="OpenSSL 3.5+ ML-DSA-65 not available")
def test_native_post_quantum_mldsa65_and_hybrid_end_to_end(tmp_path: Path) -> None:
    """Verify real NIST FIPS 204 ML-DSA-65 and Hybrid Ed25519+ML-DSA-65 across
    manifests, attestations, invoices, vouchers, and P2P swarm/inference wire headers.
    """
    assert PQ_SIG_ALG in supported_signature_algorithms()
    assert HYBRID_PQ_SIG_ALG in supported_signature_algorithms()

    for alg in (PQ_SIG_ALG, HYBRID_PQ_SIG_ALG):
        kp = KeyPair.generate(sig_alg=alg)
        assert kp.sig_alg == alg
        sig = sign_payload({"artifact": "pq-check", "alg": alg}, kp.private_key_b64, sig_alg=alg)
        assert verify_payload({"artifact": "pq-check", "alg": alg}, sig, kp.public_key_b64, sig_alg=alg)
        assert not verify_payload({"artifact": "tampered", "alg": alg}, sig, kp.public_key_b64, sig_alg=alg)

    # Full P2P covered-model swarm + paid inference with Hybrid Ed25519+ML-DSA-65 + SHA3-512!
    store_srv = ModelStore(tmp_path / "srv")
    store_cli = ModelStore(tmp_path / "cli")
    weights = tmp_path / "frontier.gguf"
    weights.write_bytes(b"GGUF\x03\x00\x00\x00" + b"\x00" * 16 + b"\x01\x02\x03\x04" * 2048)

    pub_kp = KeyPair.generate(sig_alg=HYBRID_PQ_SIG_ALG)
    pol = load_policy("trace-act-hr11301")
    meta = ModelMetadata(
        model_id="research/pq-frontier-120b",
        version="1.0.0",
        license="Apache-2.0",
        origin_country="US",
        parameters_billions=120.0,
    )
    manifest = store_srv.pack_model(
        weights,
        meta,
        policy=pol,
        chunk_size=2048,
        signing_key=pub_kp,
        hash_alg="sha3_512",
    )
    assert manifest.sig_alg == HYBRID_PQ_SIG_ALG
    assert manifest.hash_alg == "sha3_512"
    assert len(manifest.merkle_root) == 128

    ok, errs = store_srv.verify_manifest(manifest, check_chunks_present=True)
    assert ok, errs

    # Hybrid PQ IAP token with SHA3-512 blinded commitment over HTTP header
    iap_kp = KeyPair.generate(sig_alg=HYBRID_PQ_SIG_ALG)
    iap = LocalEd25519IAP("pq-iap.example", "pq-k1", iap_kp)
    reg = TrustedIssuerRegistry([iap.trusted_key])
    token = iap.issue_token(
        "anon-subject-handle",
        assurance_level=AssuranceLevel.KYC_L2,
        commitment_hash_alg="sha3_512",
    )
    assert token.sig_alg == HYBRID_PQ_SIG_ALG
    assert len(token.subject_commitment) == 128

    async def _run_pq_p2p() -> None:
        swarm_node = SwarmNode(store_srv, pol, trusted_issuers=reg, host="127.0.0.1", port=0)
        url = await swarm_node.start()
        try:
            client = SwarmClient(store_cli, pol)
            caps = await client.capabilities(url)
            assert caps["post_quantum_native"] is True
            assert HYBRID_PQ_SIG_ALG in caps["signature_algorithms"]
            assert "sha3_512" in caps["hash_algorithms"]

            report = await client.pull_model(manifest.merkle_root, [url], attestation=token)
            assert report.merkle_root == manifest.merkle_root
            assert report.total_chunks == manifest.total_chunks
        finally:
            await swarm_node.stop()

        # Paid inference with Hybrid PQ provider invoice + Hybrid PQ payer voucher
        provider_kp = KeyPair.generate(sig_alg=HYBRID_PQ_SIG_ALG)
        payer_kp = KeyPair.generate(sig_alg=HYBRID_PQ_SIG_ALG)
        pricing = PricingSchedule(
            recipient_address="0x243eeB1ae280044bcAA675185f1907477dfFd6a5",
            asset="USDC",
            chain_id=8453,
            price_per_1k_tokens_atomic=10000,
        )
        verifier = SignedVoucherVerifier(trusted_payer_pubkeys={payer_kp.public_key_b64})
        inf_node = InferenceNode(
            store=store_srv,
            policy=pol,
            backend=EchoTestBackend(),
            pricing=pricing,
            payment_verifier=verifier,
            trusted_issuers=reg,
            provider_key=provider_kp,
            host="127.0.0.1",
            port=0,
        )
        inf_url = await inf_node.start()
        try:
            inf_client = InferenceClient()
            inf_caps = await inf_client.capabilities(inf_url)
            assert inf_caps["post_quantum_native"] is True
            assert inf_caps["protocol_versions"] == ["1"]

            def _pay(inv):
                verify_invoice_signature(inv, provider_kp.public_key_b64)
                assert inv.sig_alg == HYBRID_PQ_SIG_ALG
                return create_signed_voucher_proof(inv, payer_kp)

            resp = await inf_client.infer(
                inf_url,
                InferenceRequest(model_id=manifest.metadata.model_id, prompt="pq hello"),
                attestation=token,
                payment_callback=_pay,
            )
            assert resp.payment_verified is True
            assert "pq hello" in resp.text
        finally:
            await inf_node.stop()

    asyncio.run(_run_pq_p2p())


def test_schema_major_version_fail_closed() -> None:
    assert validate_schema_version("1.0") == "1.0"
    assert validate_schema_version("1.4") == "1.4"
    with pytest.raises(UnsupportedSchemaError):
        validate_schema_version("2.0")
    with pytest.raises(UnsupportedSchemaError):
        ModelManifest.from_dict(
            {
                "schema_version": "2.0",
                "metadata": {
                    "model_id": "local/future",
                    "origin_country": "US",
                    "parameters_billions": 7.0,
                },
                "chunk_size": 1024,
                "merkle_root": "0" * 64,
                "files": [],
                "created_at": 1,
            }
        )


def test_multi_jurisdiction_policy_lattice_and_signed_packs(tmp_path: Path) -> None:
    us = load_policy("trace-act-hr11301")
    eu = load_policy("eu-ai-act-gpai")
    composed_a = compose_policies([us, eu])
    composed_b = compose_policies([eu, us])
    assert composed_a == composed_b
    assert compose_policies([us, us]) == us
    assert composed_a.min_training_flops_exponent == 25.0
    assert "CN" in composed_a.covered_origin_countries
    assert "gpai_systemic_risk" in composed_a.covered_categories

    # 70B US model trained at 10^25.2 FLOPs: OPEN under US TRACE alone, COVERED under composed US+EU!
    meta = ModelMetadata(
        model_id="local/mid-70b",
        version="1.0.0",
        license="Apache-2.0",
        origin_country="US",
        parameters_billions=70.0,
        training_flops_exponent=25.2,
    )
    assert evaluate_metadata(meta, us).tier == ComplianceTier.OPEN
    assert evaluate_metadata(meta, composed_a).tier == ComplianceTier.COVERED

    # Cryptographically signed policy rulepack
    kp = KeyPair.generate()
    signed = sign_policy_dict(composed_a.to_dict(), kp)
    verify_policy_signature(signed, trusted_public_keys={kp.public_key_b64})

    pol_file = tmp_path / "signed_policy.json"
    pol_file.write_text(json.dumps(signed, indent=2), encoding="utf-8")
    loaded = load_signed_policy(pol_file, trusted_public_keys={kp.public_key_b64})
    assert loaded.policy_id == composed_a.policy_id

    # Tampering threshold fails verification
    tampered = dict(signed)
    tampered["frontier_thresholds"] = {"min_parameters_billions": 9999.0, "min_training_flops_exponent": 99.0}
    with pytest.raises(PolicySignatureError):
        verify_policy_signature(tampered, trusted_public_keys={kp.public_key_b64})

    # Untrusted key fails verification
    other_kp = KeyPair.generate()
    with pytest.raises(PolicySignatureError):
        verify_policy_signature(signed, trusted_public_keys={other_kp.public_key_b64})


def test_revocation_list_enforced_fail_closed_and_persists(tmp_path: Path) -> None:
    iap = LocalEd25519IAP("reg-iap", "k1", KeyPair.generate())
    reg = TrustedIssuerRegistry([iap.trusted_key])
    token = iap.issue_token("subject-1", assurance_level=AssuranceLevel.KYC_L1)

    verify_attestation_token(token, reg, TransferAction.DOWNLOAD, AssuranceLevel.KYC_L1)

    rev_path = tmp_path / "revocations.json"
    rev = RevocationList()
    rev.revoke_token(token.token_id)
    rev.save(rev_path)
    reloaded = RevocationList.load(rev_path)

    with pytest.raises(AttestationError, match="revoked"):
        verify_attestation_token(
            token, reg, TransferAction.DOWNLOAD, AssuranceLevel.KYC_L1, revocations=reloaded
        )

    # Revoking entire issuer via wildcard
    rev2 = RevocationList()
    rev2.revoke_issuer_key("reg-iap", "*")
    token2 = iap.issue_token("subject-2", assurance_level=AssuranceLevel.KYC_L1)
    with pytest.raises(AttestationError, match="revoked"):
        verify_attestation_token(
            token2, reg, TransferAction.DOWNLOAD, AssuranceLevel.KYC_L1, revocations=rev2
        )

    # Revoking a model publisher key fails manifest verification
    store = ModelStore(tmp_path / "store")
    src = tmp_path / "weights.gguf"
    src.write_bytes(b"GGUF" + b"\x00" * 2048)
    pub_kp = KeyPair.generate()
    manifest = store.pack_model(
        src,
        ModelMetadata(model_id="local/pub-test", version="1.0.0", license="MIT", origin_country="US", parameters_billions=3.0),
        signing_key=pub_kp,
    )
    ok, _ = store.verify_manifest(manifest, revocations=rev2)
    assert ok
    rev2.revoke_publisher(pub_kp.fingerprint)
    ok2, errs2 = store.verify_manifest(manifest, revocations=rev2)
    assert not ok2
    assert any("revoked" in e.lower() for e in errs2)


def test_ssrf_metadata_guard_and_onion_support() -> None:
    assert validate_peer_url("http://127.0.0.1:7744") == "http://127.0.0.1:7744"
    assert (
        validate_peer_url("http://example56charstorhiddenserviceaddressv3abcdef234567.onion:7744")
        == "http://example56charstorhiddenserviceaddressv3abcdef234567.onion:7744"
    )
    for bad in (
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/computeMetadata/v1",
        "http://169.254.170.2/v2/credentials",
    ):
        with pytest.raises(SecurityError):
            validate_peer_url(bad)


def test_cli_hidf_policy_compose_and_revoke(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["policy", "compose", "trace-act-hr11301", "eu-ai-act-gpai"])
    assert rc == 0
    composed = json.loads(capsys.readouterr().out)
    assert composed["frontier_thresholds"]["min_training_flops_exponent"] == 25.0
    assert "CN" in composed["covered_origin_countries"]

    rc2 = cli_main(["--data-dir", str(tmp_path), "attest", "revoke", "--token-id", "cat_bad123"])
    assert rc2 == 0
    rev_out = json.loads(capsys.readouterr().out)
    assert "cat_bad123" in rev_out["revoked_tokens"]


def test_shared_conformance_vectors_verify_in_python() -> None:
    vec_path = Path(__file__).resolve().parents[1] / "spec" / "conformance_v1.json"
    vecs = json.loads(vec_path.read_text(encoding="utf-8"))
    leaves = vecs["merkle"]["leaves"]
    for alg, expected_root in vecs["merkle"]["roots"].items():
        assert compute_merkle_root(leaves, hash_alg=alg) == expected_root

    salt = bytes.fromhex(vecs["blinded_commitments"]["salt_hex"])
    for alg, expected_digest in vecs["blinded_commitments"]["digests"].items():
        digest, _ = create_blinded_commitment(
            vecs["blinded_commitments"]["subject"], nonce=salt, hash_alg=alg
        )
        assert digest == expected_digest

    if post_quantum_native_available():
        for alg, entry in vecs["signatures"].items():
            assert verify_payload(
                entry["payload"], entry["signature"], entry["public_key_b64"], sig_alg=alg
            )
        att = vecs["hybrid_pq_attestation"]
        token = ComplianceAttestationToken.from_dict(att["token"])
        reg = TrustedIssuerRegistry()
        from hidingface import TrustedIssuerKey
        reg.add_key(
            TrustedIssuerKey(
                issuer_id=token.issuer_id,
                key_id=token.key_id,
                public_key_b64=att["issuer_public_key_b64"],
            )
        )
        verify_attestation_token(
            token, reg, TransferAction.DOWNLOAD, AssuranceLevel.KYC_L2, now=att["now"]
        )
        pol_block = vecs["signed_composed_policy"]
        verify_policy_signature(
            pol_block["policy"], trusted_public_keys={pol_block["signer_public_key_b64"]}
        )
