"""LLM reasoning engine supporting Hugging Face Foundation-Sec-8B & grounded fallback."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from typing import Any, Dict, List, Optional

from cyberflux.reasoning.explainability import aggregate_ml_drivers, verify_citations
from cyberflux.schemas import (
    EvidenceCitation,
    IncidentBundle,
    IncidentReport,
    RAGChunk,
    RecommendedAction,
    SeverityLevel,
)

logger = logging.getLogger(__name__)


def _is_external_ip(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback)
    except ValueError:
        return False


def _score_to_severity(score: float, bundle: IncidentBundle) -> SeverityLevel:
    cats = {d.predicted_category for d in bundle.detections}
    has_active_post_exploit = bool(
        cats & {"C2_Exfiltration", "Remote_Execution_CredDump"}
    )
    has_allowed_exploit = any(
        d.predicted_category == "Exploit_CVE_Injection" and ev.status.lower() == "allowed"
        for ev, d in zip(bundle.events, bundle.detections)
    )
    if score >= 0.85 or has_active_post_exploit or has_allowed_exploit:
        return SeverityLevel.CRITICAL
    if score >= 0.70:
        return SeverityLevel.HIGH
    if score >= 0.50:
        return SeverityLevel.MEDIUM
    return SeverityLevel.LOW


class IncidentReasoningEngine:
    """Generates explainable, evidence-grounded IncidentReport objects."""

    def __init__(
        self,
        llm_model: str = "fdtn-ai/Foundation-Sec-8B-Instruct",
        backend: str = "auto",
    ) -> None:
        self.llm_model = llm_model
        self.requested_backend = backend

    def _resolve_backend(self) -> str:
        if self.requested_backend in {"hf_api", "local_hf", "local_ollama", "grounded_synthesizer"}:
            return self.requested_backend
        if os.getenv("HF_TOKEN"):
            return "hf_api"
        if os.getenv("CYBERFLUX_OLLAMA_MODEL"):
            return "local_ollama"
        return "grounded_synthesizer"

    def analyze(self, bundle: IncidentBundle, rag_chunks: List[RAGChunk]) -> IncidentReport:
        backend = self._resolve_backend()
        raw_llm_data: Optional[Dict[str, Any]] = None
        used_backend = "grounded_evidence_synthesizer"

        if backend == "hf_api":
            raw_llm_data = self._call_hf_inference_api(bundle, rag_chunks)
            if raw_llm_data is not None:
                used_backend = f"hf_api:{self.llm_model}"
        elif backend == "local_hf":
            raw_llm_data = self._call_local_hf(bundle, rag_chunks)
            if raw_llm_data is not None:
                used_backend = f"local_hf:{self.llm_model}"
        elif backend == "local_ollama":
            raw_llm_data = self._call_local_ollama(bundle, rag_chunks)
            if raw_llm_data is not None:
                used_backend = f"local_ollama:{os.getenv('CYBERFLUX_OLLAMA_MODEL', self.llm_model)}"

        if raw_llm_data is not None:
            return self._build_from_llm_json(bundle, rag_chunks, raw_llm_data, used_backend)

        return self._synthesize_grounded_report(bundle, rag_chunks, used_backend)

    def _build_prompt(self, bundle: IncidentBundle, rag_chunks: List[RAGChunk]) -> str:
        events_summary = [
            {
                "event_id": ev.event_id,
                "timestamp": ev.timestamp.isoformat(),
                "src_ip": ev.src_ip,
                "dst_ip": ev.dst_ip,
                "username": ev.username,
                "hostname": ev.hostname,
                "status": ev.status,
                "category": det.predicted_category,
                "threat_score": det.threat_score,
                "raw_message": ev.raw_message,
            }
            for ev, det in zip(bundle.events, bundle.detections)
        ]
        kb_summary = [
            {
                "chunk_id": ch.chunk_id,
                "title": ch.title,
                "technique_id": ch.technique_id,
                "content": ch.content,
            }
            for ch in rag_chunks
        ]
        iocs = [{"text": i.text, "type": i.entity_type} for i in bundle.all_iocs]
        return (
            "You are CyberFluxAI, an expert SOC Incident Response analyst. "
            "Analyze the correlated events, extracted IOCs, and retrieved MITRE/NIST playbooks. "
            "Respond ONLY with valid JSON containing keys: "
            "title (string), threat_description (string), mitre_techniques (list of strings), "
            "reasoning_trace (list of step-by-step strings), "
            "evidence_citations (list of {claim, source_type, source_id, snippet}).\n\n"
            f"INCIDENT_ID: {bundle.incident_id}\n"
            f"PRIMARY_ENTITY: {bundle.primary_entity}\n"
            f"ATTACK_STAGE: {bundle.predicted_attack_stage}\n"
            f"EVENTS: {json.dumps(events_summary)}\n"
            f"IOCS: {json.dumps(iocs)}\n"
            f"RETRIEVED_PLAYBOOKS: {json.dumps(kb_summary)}\n"
        )

    def _call_hf_inference_api(
        self, bundle: IncidentBundle, rag_chunks: List[RAGChunk]
    ) -> Optional[Dict[str, Any]]:
        token = os.getenv("HF_TOKEN")
        if not token:
            return None
        try:
            from huggingface_hub import InferenceClient

            client = InferenceClient(model=self.llm_model, token=token)
            prompt = self._build_prompt(bundle, rag_chunks)
            resp = client.chat_completion(
                messages=[{"role": "user", "content": prompt}],
                max_tokens=900,
                temperature=0.1,
            )
            content = resp.choices[0].message.content or ""
            return self._extract_json(content)
        except Exception as exc:
            logger.warning("HF Inference API call failed (%s); falling back to grounded synthesizer.", exc)
            return None

    def _call_local_hf(
        self, bundle: IncidentBundle, rag_chunks: List[RAGChunk]
    ) -> Optional[Dict[str, Any]]:
        try:
            import torch
            from transformers import AutoModelForCausalLM, AutoTokenizer

            tokenizer = AutoTokenizer.from_pretrained(self.llm_model)
            model = AutoModelForCausalLM.from_pretrained(
                self.llm_model,
                torch_dtype=torch.float16 if torch.cuda.is_available() else torch.float32,
                device_map="auto" if torch.cuda.is_available() else None,
            )
            prompt = self._build_prompt(bundle, rag_chunks)
            inputs = tokenizer(prompt, return_tensors="pt")
            if torch.cuda.is_available():
                inputs = {k: v.to(model.device) for k, v in inputs.items()}
            out = model.generate(**inputs, max_new_tokens=700, do_sample=False)
            text = tokenizer.decode(out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)
            return self._extract_json(text)
        except Exception as exc:
            logger.warning("Local HF LLM inference failed (%s); falling back to grounded synthesizer.", exc)
            return None

    def _call_local_ollama(
        self, bundle: IncidentBundle, rag_chunks: List[RAGChunk]
    ) -> Optional[Dict[str, Any]]:
        try:
            import httpx

            model_name = os.getenv("CYBERFLUX_OLLAMA_MODEL", "foundation-sec-8b-q4")
            base_url = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
            prompt = self._build_prompt(bundle, rag_chunks)
            resp = httpx.post(
                f"{base_url}/api/chat",
                json={
                    "model": model_name,
                    "messages": [{"role": "user", "content": prompt}],
                    "stream": False,
                    "options": {"temperature": 0.1},
                },
                timeout=60.0,
            )
            resp.raise_for_status()
            content = resp.json().get("message", {}).get("content", "")
            return self._extract_json(content)
        except Exception as exc:
            logger.warning("Local Ollama inference failed (%s); falling back to grounded synthesizer.", exc)
            return None

    @staticmethod
    def _extract_json(text: str) -> Optional[Dict[str, Any]]:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            return None
        try:
            return json.loads(match.group(0))
        except json.JSONDecodeError:
            return None

    def _build_from_llm_json(
        self,
        bundle: IncidentBundle,
        rag_chunks: List[RAGChunk],
        data: Dict[str, Any],
        used_backend: str,
    ) -> IncidentReport:
        base = self._synthesize_grounded_report(bundle, rag_chunks, used_backend)
        citations = [
            EvidenceCitation(**c)
            for c in data.get("evidence_citations", [])
            if isinstance(c, dict) and {"claim", "source_type", "source_id", "snippet"} <= c.keys()
        ]
        if not citations:
            citations = base.evidence_citations
        verified_cits, faithfulness = verify_citations(citations, bundle, rag_chunks)
        return base.model_copy(
            update={
                "title": str(data.get("title") or base.title),
                "threat_description": str(data.get("threat_description") or base.threat_description),
                "mitre_techniques": list(data.get("mitre_techniques") or base.mitre_techniques),
                "reasoning_trace": list(data.get("reasoning_trace") or base.reasoning_trace),
                "evidence_citations": verified_cits,
                "citation_faithfulness": faithfulness,
                "llm_backend_used": used_backend,
            }
        )

    def _synthesize_grounded_report(
        self,
        bundle: IncidentBundle,
        rag_chunks: List[RAGChunk],
        used_backend: str,
    ) -> IncidentReport:
        top_drivers = aggregate_ml_drivers(bundle, top_k=5)
        severity = _score_to_severity(bundle.aggregated_score, bundle)
        cats = sorted({d.predicted_category for d in bundle.detections})

        techniques: List[str] = []
        for ch in rag_chunks:
            if ch.technique_id and ch.technique_id not in techniques:
                techniques.append(f"{ch.technique_id} ({ch.title.split(' - ')[-1]})")

        src_ips = sorted({ev.src_ip for ev in bundle.events if ev.src_ip})
        dst_ips = sorted({ev.dst_ip for ev in bundle.events if ev.dst_ip})
        users = sorted({ev.username for ev in bundle.events if ev.username and ev.username != "anonymous"})
        cves = sorted({i.text.upper() for i in bundle.all_iocs if "CVE" in i.entity_type or i.text.upper().startswith("CVE-")})

        title = f"[{severity.value}] {bundle.predicted_attack_stage} on {bundle.primary_entity}"
        threat_description = (
            f"Correlated {len(bundle.events)} security event(s) targeting '{bundle.primary_entity}' "
            f"(aggregated threat score: {bundle.aggregated_score:.2f}). "
            f"Detected threat categories: {', '.join(cats)}. "
            f"Observed source IP(s): {', '.join(src_ips) or 'N/A'}; "
            f"destination IP(s): {', '.join(dst_ips) or 'N/A'}; "
            f"associated account(s): {', '.join(users) or 'N/A'}."
        )
        if cves:
            threat_description += f" Referenced vulnerability indicator(s): {', '.join(cves)}."

        driver_str = ", ".join(
            f"{d.feature}={d.value} ({d.contribution:+.3f})" for d in top_drivers[:3]
        )
        reasoning_trace = [
            f"Step 1 (Telemetry & ML Detection): Correlated {len(bundle.events)} alert(s) on {bundle.primary_entity}; top ML risk drivers: {driver_str}.",
            f"Step 2 (HF IOC Extraction): Identified {len(bundle.all_iocs)} indicator(s) including {', '.join(i.text for i in bundle.all_iocs[:5]) or 'none'}.",
            f"Step 3 (RAG Playbook Grounding): Retrieved {len(rag_chunks)} cybersecurity knowledge reference(s) ({', '.join(c.chunk_id for c in rag_chunks[:4])}).",
            f"Step 4 (Severity & Containment Mapping): Assigned {severity.value} severity based on {bundle.predicted_attack_stage} and generated policy-gated response actions.",
        ]

        citations: List[EvidenceCitation] = []
        for ev, det in zip(bundle.events[:4], bundle.detections[:4]):
            citations.append(
                EvidenceCitation(
                    claim=f"Event {ev.event_id} classified as {det.predicted_category} (score {det.threat_score:.2f}).",
                    source_type="raw_log",
                    source_id=ev.event_id,
                    snippet=ev.raw_message[:180],
                )
            )
        for ch in rag_chunks[:3]:
            citations.append(
                EvidenceCitation(
                    claim=f"Guidance grounded in {ch.title}.",
                    source_type="rag_knowledge",
                    source_id=ch.chunk_id,
                    snippet=ch.content[:180],
                )
            )
        for d in top_drivers[:2]:
            citations.append(
                EvidenceCitation(
                    claim=f"ML feature '{d.feature}' contributed {d.contribution:+.3f} to risk score.",
                    source_type="ml_feature",
                    source_id=d.feature,
                    snippet=f"feature={d.feature}, observed_value={d.value}, marginal_contribution={d.contribution:+.4f}",
                )
            )

        verified_cits, faithfulness = verify_citations(citations, bundle, rag_chunks)
        actions = self._recommend_actions(bundle, cves, users)

        return IncidentReport(
            incident_id=bundle.incident_id,
            title=title,
            severity=severity,
            severity_score=bundle.aggregated_score,
            threat_description=threat_description,
            mitre_techniques=techniques,
            reasoning_trace=reasoning_trace,
            evidence_citations=verified_cits,
            citation_faithfulness=faithfulness,
            recommended_actions=actions,
            top_ml_drivers=top_drivers,
            extracted_iocs=bundle.all_iocs,
            retrieved_context=rag_chunks,
            llm_backend_used=used_backend,
        )

    @staticmethod
    def _recommend_actions(
        bundle: IncidentBundle, cves: List[str], users: List[str]
    ) -> List[RecommendedAction]:
        actions: List[RecommendedAction] = []
        idx = 1

        actions.append(
            RecommendedAction(
                action_id=f"{bundle.incident_id}-ACT-{idx}",
                action_type="create_ticket",
                target=bundle.primary_entity,
                description=f"Open high-priority SOC investigation ticket for {bundle.primary_entity}.",
                risk_level=SeverityLevel.LOW,
                command_preview=f"soar-cli ticket create --incident {bundle.incident_id} --host {bundle.primary_entity}",
                rollback_step="Close ticket as false positive if cleared by analyst.",
            )
        )
        idx += 1

        ext_ips = sorted(
            {
                ip
                for ev in bundle.events
                for ip in (ev.src_ip, ev.dst_ip)
                if _is_external_ip(ip)
            }
        )
        for ip in ext_ips[:2]:
            actions.append(
                RecommendedAction(
                    action_id=f"{bundle.incident_id}-ACT-{idx}",
                    action_type="block_ip",
                    target=ip,
                    description=f"Block malicious external IP {ip} at perimeter firewall.",
                    risk_level=SeverityLevel.MEDIUM,
                    command_preview=f"fw-ctl deny --direction both --ip {ip} --ttl 24h",
                    rollback_step=f"fw-ctl allow --ip {ip}",
                )
            )
            idx += 1

        cats = {d.predicted_category for d in bundle.detections}
        if users and ("Brute_Force_Auth" in cats or "Remote_Execution_CredDump" in cats):
            for user in users[:2]:
                actions.append(
                    RecommendedAction(
                        action_id=f"{bundle.incident_id}-ACT-{idx}",
                        action_type="disable_user",
                        target=user,
                        description=f"Revoke active sessions and temporarily disable account '{user}'.",
                        risk_level=SeverityLevel.HIGH,
                        command_preview=f"iam-ctl revoke-sessions --user {user} && iam-ctl disable --user {user}",
                        rollback_step=f"iam-ctl enable --user {user} && iam-ctl force-password-reset --user {user}",
                    )
                )
                idx += 1

        if "C2_Exfiltration" in cats or "Remote_Execution_CredDump" in cats:
            actions.append(
                RecommendedAction(
                    action_id=f"{bundle.incident_id}-ACT-{idx}",
                    action_type="isolate_host",
                    target=bundle.primary_entity,
                    description=f"Network-quarantine compromised host '{bundle.primary_entity}' via EDR while preserving memory forensics.",
                    risk_level=SeverityLevel.CRITICAL,
                    command_preview=f"edr-ctl isolate-host --hostname {bundle.primary_entity} --preserve-forensics",
                    rollback_step=f"edr-ctl unisolate-host --hostname {bundle.primary_entity}",
                )
            )
            idx += 1

        if cves or "Exploit_CVE_Injection" in cats:
            cve_str = ", ".join(cves) if cves else "CVE-2021-44228"
            actions.append(
                RecommendedAction(
                    action_id=f"{bundle.incident_id}-ACT-{idx}",
                    action_type="patch_or_waf_rule",
                    target=bundle.primary_entity,
                    description=f"Deploy WAF virtual patch for {cve_str} and block outbound LDAP/RMI egress.",
                    risk_level=SeverityLevel.HIGH,
                    command_preview=f"waf-ctl deploy-rule --cve {cve_str} --target {bundle.primary_entity}",
                    rollback_step=f"waf-ctl disable-rule --cve {cve_str} --target {bundle.primary_entity}",
                )
            )

        return actions
