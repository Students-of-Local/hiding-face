#!/usr/bin/env python3
"""Example: Implementing a custom InferenceBackend in the Isidore framework.

Any local engine (llama.cpp, MLX, vLLM, ONNX Runtime, or custom Python) plugs
into Isidore by implementing one async method: `generate(manifest, request)`.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import isidore


class UppercaseCustomBackend:
    """Minimal custom backend demonstrating the InferenceBackend protocol."""

    async def generate(
        self,
        manifest: isidore.ModelManifest,
        request: isidore.InferenceRequest,
    ) -> tuple[str, int, int]:
        out = f"{request.prompt.upper()} (served from {manifest.metadata.model_id})"
        return out, len(request.prompt.split()), len(out.split())


async def main() -> None:
    print("Custom backend satisfies InferenceBackend:", hasattr(UppercaseCustomBackend(), "generate"))
    print("Built-in OpenAICompatibleBackend connects to llama-server, Ollama, vLLM, or Local Studio:")
    backend = isidore.OpenAICompatibleBackend(base_url="http://127.0.0.1:8080")
    print("  upstream:", backend.base_url)


if __name__ == "__main__":
    asyncio.run(main())
