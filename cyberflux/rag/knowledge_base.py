"""Load curated MITRE ATT&CK, NIST SP 800-61, CVE/KEV, and Sigma knowledge chunks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

from cyberflux.schemas import RAGChunk


def load_knowledge_base(path: str | Path) -> List[RAGChunk]:
    kb_path = Path(path)
    if not kb_path.exists():
        raise FileNotFoundError(f"Knowledge base file not found: {kb_path}")
    raw = json.loads(kb_path.read_text(encoding="utf-8"))
    return [RAGChunk(**item) for item in raw]
