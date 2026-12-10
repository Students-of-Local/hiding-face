# Decentralization and Availability

Hiding Face has no central tracker, no single model hub, and no required
cloud account.

## Decentralized Model Distribution

1. **Content addressing:** Every model is identified by its 64-character
   SHA-256 Merkle root. Any peer holding the chunks can serve them
   without trusting the peer's identity or reputation.
2. **Peer Exchange (PEX):** Seed peers advertise additional peers at
   `/v1/peers`. Clients discover the swarm directly from peers they
   already trust.
3. **Adversarial peer quarantine:** If a peer returns even one flipped
   bit, SHA-256 verification catches it immediately, quarantines that
   peer, and pulls the chunk from another peer.
4. **Network privacy:** Pass `--proxy socks5h://127.0.0.1:9050` to route
   peer connections over Tor or another SOCKS5h proxy with remote DNS
   resolution.

## Censorship-Resistant Code Mirroring

The repository contains only clean-room MIT-licensed Python code, JSON
policy templates, and original vector assets. It hosts zero model
weights and zero user data.

To keep copies available across independent Git forges (Forgejo,
Codeberg, Gitea, self-hosted SSH servers, or offline archives), run:

```sh
./scripts/mirror_repo.sh ./dist-mirror \
  ssh://git@your-forge.example/org/hiding-face.git
```

This creates a self-contained git bundle with `SHA256SUMS` and mirrors
all refs to every listed remote.
