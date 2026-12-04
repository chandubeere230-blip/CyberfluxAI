"""Correlate related malicious detections into multi-event IncidentBundle objects."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Dict, List, Tuple

from cyberflux.schemas import DetectionResult, IncidentBundle, IOCEntity, SecurityEvent


class EventCorrelator:
    """Groups correlated suspicious events by host/IP/time window into incidents."""

    def __init__(self, window_minutes: int = 30, max_events_per_incident: int = 25) -> None:
        self.window = timedelta(minutes=window_minutes)
        self.max_events = max_events_per_incident

    def correlate(
        self,
        events: List[SecurityEvent],
        detections: List[DetectionResult],
    ) -> List[IncidentBundle]:
        det_map: Dict[str, DetectionResult] = {d.event_id: d for d in detections}
        suspicious_pairs: List[Tuple[SecurityEvent, DetectionResult]] = [
            (ev, det_map[ev.event_id])
            for ev in sorted(events, key=lambda e: e.timestamp)
            if ev.event_id in det_map and det_map[ev.event_id].is_malicious
        ]

        if not suspicious_pairs:
            return []

        # Group by primary target host or source IP so multi-stage attacks consolidate cleanly.
        buckets: Dict[str, List[Tuple[SecurityEvent, DetectionResult]]] = defaultdict(list)
        for ev, det in suspicious_pairs:
            key = ev.hostname or ev.dst_ip or ev.src_ip or ev.event_id
            buckets[key].append((ev, det))

        incidents: List[IncidentBundle] = []
        inc_idx = 1

        for entity_key, pairs in buckets.items():
            current_group: List[Tuple[SecurityEvent, DetectionResult]] = []
            for ev, det in pairs:
                if not current_group:
                    current_group.append((ev, det))
                    continue
                last_ev = current_group[-1][0]
                if (
                    ev.timestamp - last_ev.timestamp <= self.window
                    and len(current_group) < self.max_events
                ):
                    current_group.append((ev, det))
                else:
                    incidents.append(self._build_bundle(inc_idx, entity_key, current_group))
                    inc_idx += 1
                    current_group = [(ev, det)]
            if current_group:
                incidents.append(self._build_bundle(inc_idx, entity_key, current_group))
                inc_idx += 1

        return sorted(incidents, key=lambda b: b.aggregated_score, reverse=True)

    def _build_bundle(
        self,
        idx: int,
        entity_key: str,
        group: List[Tuple[SecurityEvent, DetectionResult]],
    ) -> IncidentBundle:
        events = [ev for ev, _ in group]
        dets = [det for _, det in group]

        max_score = max(d.threat_score for d in dets)
        avg_score = sum(d.threat_score for d in dets) / len(dets)
        # Multi-stage bonus when multiple distinct malicious categories appear together
        categories = {d.predicted_category for d in dets}
        multi_stage_bonus = min(0.15, 0.05 * max(0, len(categories) - 1))
        aggregated_score = round(min(1.0, 0.65 * max_score + 0.35 * avg_score + multi_stage_bonus), 4)

        stage = self._infer_attack_stage(categories)
        seen_iocs: Dict[Tuple[str, str], IOCEntity] = {}
        for det in dets:
            for ioc in det.extracted_iocs:
                k = (ioc.text.lower(), ioc.entity_type)
                if k not in seen_iocs or ioc.confidence > seen_iocs[k].confidence:
                    seen_iocs[k] = ioc

        return IncidentBundle(
            incident_id=f"INC-{idx:04d}",
            created_at=events[-1].timestamp,
            primary_entity=entity_key,
            events=events,
            detections=dets,
            aggregated_score=aggregated_score,
            predicted_attack_stage=stage,
            all_iocs=list(seen_iocs.values()),
        )

    @staticmethod
    def _infer_attack_stage(categories: set[str]) -> str:
        if "C2_Exfiltration" in categories or "Remote_Execution_CredDump" in categories:
            return "Active Post-Exploitation & Command/Control"
        if "Exploit_CVE_Injection" in categories:
            return "Initial Access / Application Exploitation"
        if "Brute_Force_Auth" in categories:
            return "Credential Access / Brute Force"
        if any(c in categories for c in ("UNSW_Backdoor", "UNSW_Shellcode", "UNSW_Worms")):
            return "Active Exploitation / Backdoor & Shellcode"
        if "UNSW_Exploits" in categories or "UNSW_Fuzzers" in categories:
            return "Network Exploitation / Fuzzing Attack"
        if "UNSW_DoS" in categories:
            return "Network Denial of Service (DoS)"
        if "UNSW_Reconnaissance" in categories or "UNSW_Analysis" in categories:
            return "Reconnaissance & Network Scanning"
        return ", ".join(sorted(categories))
