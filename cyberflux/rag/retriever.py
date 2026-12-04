"""Two-stage cybersecurity RAG: Bi-Encoder retrieval + Cross-Encoder reranking."""

from __future__ import annotations

import logging
import os
from typing import List, Optional

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from cyberflux.rag.knowledge_base import load_knowledge_base
from cyberflux.schemas import IncidentBundle, RAGChunk

logger = logging.getLogger(__name__)


class CyberRAGRetriever:
    """Retrieves and reranks cybersecurity playbooks/intel using Hugging Face encoders."""

    def __init__(
        self,
        kb_path: str = "data/knowledge_base.json",
        bi_encoder_name: str = "cisco-ai/SecureBERT2.0-biencoder",
        fallback_bi_encoder: str = "BAAI/bge-large-en-v1.5",
        cross_encoder_name: str = "cisco-ai/SecureBERT2.0-cross_encoder",
        enable_hf_models: bool = True,
        enable_hf_api: bool = True,
        local_files_only: bool = False,
    ) -> None:
        self.chunks: List[RAGChunk] = load_knowledge_base(kb_path)
        self.bi_encoder_name = bi_encoder_name
        self.fallback_bi_encoder = fallback_bi_encoder
        self.cross_encoder_name = cross_encoder_name
        self._bi_encoder = None
        self._cross_encoder = None
        self._hf_embed_client = None
        self._doc_embeddings: Optional[np.ndarray] = None
        self._backend = "TF-IDF-Offline"

        self._corpus_texts = [
            f"{c.title}. {c.category} {c.technique_id or ''} {c.tactic or ''}. {c.content}"
            for c in self.chunks
        ]
        self._tfidf = TfidfVectorizer(ngram_range=(1, 2), stop_words="english")
        self._tfidf_matrix = self._tfidf.fit_transform(self._corpus_texts)

        if enable_hf_models:
            self._try_load_hf_models(local_files_only=local_files_only)
        if self._bi_encoder is None and enable_hf_api:
            self._try_init_hf_api()

    def _try_init_hf_api(self) -> None:
        token = os.getenv("HF_TOKEN")
        if not token:
            return
        try:
            from huggingface_hub import InferenceClient

            client = InferenceClient(model=self.fallback_bi_encoder, token=token)
            embs = np.asarray(client.feature_extraction(self._corpus_texts), dtype=np.float32)
            norms = np.linalg.norm(embs, axis=1, keepdims=True)
            self._doc_embeddings = embs / np.clip(norms, 1e-12, None)
            self._hf_embed_client = client
            self._backend = f"hf_api:BiEncoder({self.fallback_bi_encoder})"
        except Exception as api_exc:
            logger.warning("HF Inference API embeddings unavailable: %s", api_exc)

    def _try_load_hf_models(self, local_files_only: bool) -> None:
        # Check torch before touching Hugging Face Hub so blocked DLLs fail immediately with 0 downloads.
        try:
            import torch  # noqa: F401
        except Exception as torch_exc:
            logger.warning("Local PyTorch unavailable; skipping local HF RAG download: %s", torch_exc)
            return

        try:
            from sentence_transformers import CrossEncoder, SentenceTransformer

            # Try local cache first; only download the primary SecureBERT2.0-biencoder if online.
            for candidate, allow_download in (
                (self.bi_encoder_name, not local_files_only),
                (self.fallback_bi_encoder, False),
            ):
                try:
                    self._bi_encoder = SentenceTransformer(candidate, local_files_only=True)
                except Exception:
                    if not allow_download:
                        continue
                    try:
                        self._bi_encoder = SentenceTransformer(candidate, local_files_only=False)
                    except Exception as exc:
                        logger.warning("Bi-encoder %s unavailable: %s", candidate, exc)
                        continue
                self._doc_embeddings = self._bi_encoder.encode(
                    self._corpus_texts, normalize_embeddings=True
                )
                self._backend = f"BiEncoder({candidate})"
                break

            if self._bi_encoder is not None:
                try:
                    self._cross_encoder = CrossEncoder(
                        self.cross_encoder_name, local_files_only=True
                    )
                    self._backend += f" + Reranker({self.cross_encoder_name})"
                except Exception:
                    if not local_files_only:
                        try:
                            self._cross_encoder = CrossEncoder(
                                self.cross_encoder_name, local_files_only=False
                            )
                            self._backend += f" + Reranker({self.cross_encoder_name})"
                        except Exception as exc:
                            logger.warning("Cross-encoder %s unavailable: %s", self.cross_encoder_name, exc)
        except Exception as exc:
            logger.warning("Local sentence-transformers unavailable: %s", exc)

    @property
    def backend_name(self) -> str:
        return self._backend

    def build_query(self, incident: IncidentBundle) -> str:
        categories = sorted({d.predicted_category for d in incident.detections})
        ioc_terms = sorted({i.text for i in incident.all_iocs})
        messages = " ".join(ev.raw_message for ev in incident.events[:5])
        return (
            f"Attack stage: {incident.predicted_attack_stage}. "
            f"Categories: {', '.join(categories)}. "
            f"IOCs: {', '.join(ioc_terms)}. "
            f"Events: {messages}"
        )

    def retrieve(
        self,
        query: str,
        top_k_retrieve: int = 10,
        top_k_rerank: int = 5,
    ) -> List[RAGChunk]:
        # Stage 1: Dense retrieval (Local HF Bi-Encoder, HF Inference API, or TF-IDF fallback)
        if self._bi_encoder is not None and self._doc_embeddings is not None:
            q_emb = self._bi_encoder.encode([query], normalize_embeddings=True)
            scores = (q_emb @ self._doc_embeddings.T)[0]
        elif self._hf_embed_client is not None and self._doc_embeddings is not None:
            q_raw = np.asarray(self._hf_embed_client.feature_extraction([query]), dtype=np.float32)
            q_norm = q_raw / np.clip(np.linalg.norm(q_raw, axis=1, keepdims=True), 1e-12, None)
            scores = (q_norm @ self._doc_embeddings.T)[0]
        else:
            q_vec = self._tfidf.transform([query])
            scores = cosine_similarity(q_vec, self._tfidf_matrix)[0]

        ranked_idx = np.argsort(scores)[::-1][: min(top_k_retrieve, len(self.chunks))]
        candidates: List[RAGChunk] = []
        for idx in ranked_idx:
            c = self.chunks[int(idx)].model_copy()
            c.retrieval_score = round(float(scores[int(idx)]), 4)
            candidates.append(c)

        # Stage 2: Cross-Encoder reranking or lexical boost fallback
        if self._cross_encoder is not None and candidates:
            pairs = [(query, f"{c.title}. {c.content}") for c in candidates]
            ce_scores = self._cross_encoder.predict(pairs)
            for chunk, ce_score in zip(candidates, ce_scores):
                chunk.rerank_score = round(float(ce_score), 4)
            candidates.sort(key=lambda ch: ch.rerank_score, reverse=True)
        else:
            q_tokens = set(query.lower().split())
            for chunk in candidates:
                c_tokens = set(f"{chunk.title} {chunk.technique_id or ''} {chunk.content}".lower().split())
                overlap = len(q_tokens & c_tokens) / max(1, len(q_tokens))
                chunk.rerank_score = round(0.75 * chunk.retrieval_score + 0.25 * overlap, 4)
            candidates.sort(key=lambda ch: ch.rerank_score, reverse=True)

        return candidates[: min(top_k_rerank, len(candidates))]
