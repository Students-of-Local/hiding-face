# Contributing to Hiding Face

Hiding Face is clean-room, MIT-licensed open-source software under
[Students of Local](https://github.com/Students-of-Local).

## Rules

- Keep changes focused on one concern per pull request.
- Never commit model weights, copyrighted third-party blobs, private keys,
  personal data, or circumvention exploits.
- Maintain zero-PII invariants across tokens, logs, and receipts.
- Write tests that fail when the behavior is broken and pass without
  sleeps or external network calls.
- Run the full verification suite before opening a PR:

```sh
pytest
python3 scripts/build_brand.py
```
