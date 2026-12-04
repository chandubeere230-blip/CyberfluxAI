"""Hugging Face SecureBERT2.0-NER + deterministic IOC extraction & threat scoring."""

from __future__ import annotations

import logging
import os
import re
from typing import List, Optional, Tuple

from cyberflux.schemas import IOCEntity, SecurityEvent

logger = logging.getLogger(__name__)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s'\"]+|(?:ldap|rmi)://[^\s'\"\}]+", re.IGNORECASE)
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
_MALWARE_TOOLS = ("Mimikatz", "Cobalt Strike", "Log4j", "Log4j2", "Log4Shell")


class HFSecurityExtractor:
    """Extracts IOCs and security entities using cisco-ai/SecureBERT2.0-NER with offline-safe fallback."""

    def __init__(
        self,
        ner_model_name: str = "cisco-ai/SecureBERT2.0-NER",
        enable_hf_model: bool = True,
        enable_hf_api: bool = True,
        local_files_only: bool = False,
    ) -> None:
        self.ner_model_name = ner_model_name
        self.enable_hf_model = enable_hf_model
        self.enable_hf_api = enable_hf_api
        self.local_files_only = local_files_only
        self._ner_pipeline = None
        self._hf_client = None
        self._backend_label = "Regex+Signature-Fallback"

        if enable_hf_model:
            self._try_load_hf_ner()
        if self._ner_pipeline is None and enable_hf_api:
            self._try_init_hf_api()

    def _try_init_hf_api(self) -> None:
        token = os.getenv("HF_TOKEN")
        if not token:
            return
        try:
            from huggingface_hub import InferenceClient

            self._hf_client = InferenceClient(model=self.ner_model_name, token=token)
            self._backend_label = f"hf_api:{self.ner_model_name}"
        except Exception as api_exc:
            logger.warning("HF Inference API NER init failed: %s", api_exc)

    def _try_load_hf_ner(self) -> None:
        # Check torch before touching Hugging Face Hub so blocked DLLs fail immediately with 0 downloads.
        try:
            import torch  # noqa: F401
        except Exception as torch_exc:
            logger.warning("Local PyTorch unavailable; skipping local HF NER download: %s", torch_exc)
            return

        try:
            from transformers import AutoModelForTokenClassification, AutoTokenizer, pipeline

            # Prefer local cache first to avoid redundant network checks/downloads.
            try:
                tokenizer = AutoTokenizer.from_pretrained(self.ner_model_name, local_files_only=True)
                model = AutoModelForTokenClassification.from_pretrained(
                    self.ner_model_name, local_files_only=True
                )
            except Exception:
                if self.local_files_only:
                    raise
                tokenizer = AutoTokenizer.from_pretrained(self.ner_model_name, local_files_only=False)
                model = AutoModelForTokenClassification.from_pretrained(
                    self.ner_model_name, local_files_only=False
                )

            self._ner_pipeline = pipeline(
                "token-classification",
                model=model,
                tokenizer=tokenizer,
                aggregation_strategy="simple",
                device=-1,
            )
            self._backend_label = self.ner_model_name
            logger.info("Loaded Hugging Face NER model: %s", self.ner_model_name)
        except Exception as exc:
            logger.warning(
                "Local HF NER unavailable (%s); falling back: %s",
                self.ner_model_name,
                exc,
            )
            self._ner_pipeline = None

    @property
    def backend_name(self) -> str:
        return self._backend_label

    def extract_iocs(self, event: SecurityEvent) -> List[IOCEntity]:
        entities: List[IOCEntity] = []
        seen: set[Tuple[str, str]] = set()
        text = event.raw_message

        # 1. Hugging Face SecureBERT2.0-NER (local pipeline or HF Inference API)
        preds = None
        if self._ner_pipeline is not None:
            try:
                preds = self._ner_pipeline(text)
            except Exception as exc:
                logger.warning("HF NER inference failed for %s: %s", event.event_id, exc)
        elif self._hf_client is not None:
            try:
                preds = self._hf_client.token_classification(text)
            except Exception as exc:
                logger.warning("HF API NER inference failed for %s: %s", event.event_id, exc)

        if preds:
            for item in preds:
                word = str(getattr(item, "word", None) or item.get("word", "")).strip()
                label = str(
                    getattr(item, "entity_group", None)
                    or (item.get("entity_group") if isinstance(item, dict) else None)
                    or (item.get("entity") if isinstance(item, dict) else "ENTITY")
                ).upper()
                score = round(
                    float(getattr(item, "score", None) or (item.get("score", 0.0) if isinstance(item, dict) else 0.0)),
                    4,
                )
                start = int(getattr(item, "start", 0) if not isinstance(item, dict) else item.get("start", 0))
                end = int(getattr(item, "end", 0) if not isinstance(item, dict) else item.get("end", 0))
                if len(word) < 2 or score < 0.45:
                    continue
                key = (word.lower(), label)
                if key not in seen:
                    seen.add(key)
                    entities.append(
                        IOCEntity(
                            text=word,
                            entity_type=label,
                            confidence=score,
                            start=start,
                            end=end,
                            source_event_id=event.event_id,
                            extractor=self._backend_label,
                        )
                    )

        # 2. High-precision structural IOC extraction (complements transformer NER)
        patterns = [
            (_CVE_RE, "VULNERABILITY_CVE", 0.99),
            (_URL_RE, "MALICIOUS_URL", 0.94),
            (_IP_RE, "IP_ADDRESS", 0.96),
            (_HASH_RE, "FILE_HASH", 0.92),
        ]
        for regex, etype, conf in patterns:
            for match in regex.finditer(text):
                val = match.group(0)
                key = (val.lower(), etype)
                if key not in seen:
                    seen.add(key)
                    entities.append(
                        IOCEntity(
                            text=val,
                            entity_type=etype,
                            confidence=conf,
                            start=match.start(),
                            end=match.end(),
                            source_event_id=event.event_id,
                            extractor="Pattern+SecureBERT2.0",
                        )
                    )

        for tool in _MALWARE_TOOLS:
            idx = text.lower().find(tool.lower())
            if idx != -1:
                key = (tool.lower(), "MALWARE_OR_SOFTWARE")
                if key not in seen:
                    seen.add(key)
                    entities.append(
                        IOCEntity(
                            text=tool,
                            entity_type="MALWARE_OR_SOFTWARE",
                            confidence=0.95,
                            start=idx,
                            end=idx + len(tool),
                            source_event_id=event.event_id,
                            extractor="Signature+SecureBERT2.0",
                        )
                    )

        return entities
