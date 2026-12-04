"""Parse and normalize heterogeneous security logs into SecurityEvent objects."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Union

from cyberflux.schemas import SecurityEvent

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_USER_RE = re.compile(r"(?:for invalid user|for user|for)\s+([A-Za-z0-9_.-]+)")


class LogNormalizer:
    """Normalizes JSON logs, CSV rows, or raw syslog lines into SecurityEvent records."""

    def normalize_many(
        self, records: Iterable[Union[Dict[str, Any], str, SecurityEvent]]
    ) -> List[SecurityEvent]:
        events: List[SecurityEvent] = []
        for idx, item in enumerate(records, start=1):
            if isinstance(item, SecurityEvent):
                events.append(item)
            elif isinstance(item, dict):
                events.append(self.from_dict(item, fallback_id=f"EVT-{idx:04d}"))
            elif isinstance(item, str) and item.strip():
                events.append(self.from_raw_line(item.strip(), event_id=f"EVT-{idx:04d}"))
        return events

    def from_json_text(self, text: str) -> List[SecurityEvent]:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            parsed = [parsed]
        return self.normalize_many(parsed)

    def from_csv_text(self, text: str) -> List[SecurityEvent]:
        reader = csv.DictReader(io.StringIO(text))
        return self.normalize_many(list(reader))

    def from_dict(self, data: Dict[str, Any], fallback_id: str = "EVT-0001") -> SecurityEvent:
        ts = data.get("timestamp")
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        elif not isinstance(ts, datetime):
            ts = datetime.now(timezone.utc)

        # Handle UNSW-NB15 NetFlow CSV rows seamlessly
        is_unsw = {"sbytes", "dbytes", "sttl", "proto"} <= data.keys()
        if is_unsw:
            flow_id = data.get("id") or fallback_id
            proto = str(data.get("proto") or "tcp")
            service = str(data.get("service") or "-")
            state = str(data.get("state") or "FIN")
            sbytes = int(float(data.get("sbytes") or 0))
            dbytes = int(float(data.get("dbytes") or 0))
            raw_msg = (
                f"UNSW-NB15 NetFlow id={flow_id} proto={proto} service={service} state={state} "
                f"dur={data.get('dur', 0)} spkts={data.get('spkts', 0)} dpkts={data.get('dpkts', 0)} "
                f"sbytes={sbytes} dbytes={dbytes} sttl={data.get('sttl', 0)} rate={data.get('rate', 0)}"
            )
            return SecurityEvent(
                event_id=f"FLOW-{flow_id}",
                timestamp=ts,
                source_type="unsw_nb15_netflow",
                protocol=proto.upper(),
                hostname=f"sensor-{service if service != '-' else proto}",
                action=f"netflow_{service if service != '-' else proto}",
                status=state,
                bytes_out=sbytes,
                bytes_in=dbytes,
                raw_message=raw_msg,
                metadata=dict(data),
            )

        raw_msg = str(data.get("raw_message") or data.get("message") or json.dumps(data))
        return SecurityEvent(
            event_id=str(data.get("event_id") or fallback_id),
            timestamp=ts,
            source_type=str(data.get("source_type") or "syslog"),
            src_ip=data.get("src_ip") or None,
            dst_ip=data.get("dst_ip") or None,
            src_port=int(data["src_port"]) if data.get("src_port") not in (None, "") else None,
            dst_port=int(data["dst_port"]) if data.get("dst_port") not in (None, "") else None,
            protocol=data.get("protocol") or None,
            username=data.get("username") or None,
            hostname=data.get("hostname") or None,
            action=str(data.get("action") or "unknown"),
            status=str(data.get("status") or "unknown"),
            failed_attempts=int(data.get("failed_attempts") or 0),
            bytes_out=int(data.get("bytes_out") or 0),
            bytes_in=int(data.get("bytes_in") or 0),
            raw_message=raw_msg,
            metadata={
                k: v
                for k, v in data.items()
                if k
                not in {
                    "event_id",
                    "timestamp",
                    "source_type",
                    "src_ip",
                    "dst_ip",
                    "src_port",
                    "dst_port",
                    "protocol",
                    "username",
                    "hostname",
                    "action",
                    "status",
                    "failed_attempts",
                    "bytes_out",
                    "bytes_in",
                    "raw_message",
                }
            },
        )

    def from_raw_line(self, line: str, event_id: str = "EVT-0001") -> SecurityEvent:
        ips = _IP_RE.findall(line)
        user_match = _USER_RE.search(line)
        lower = line.lower()

        status = "unknown"
        if any(tok in lower for tok in ("failed", "denied", "blocked", "invalid")):
            status = "failed"
        elif any(tok in lower for tok in ("accepted", "success", "allowed", "200")):
            status = "success"
        if any(tok in lower for tok in ("alert", "exploit", "mimikatz", "c2", "jndi")):
            status = "alert"

        action = "log_event"
        if "ssh" in lower:
            action = "ssh_login"
        elif "curl" in lower or "bash" in lower:
            action = "process_exec"
        elif "jndi" in lower or "http" in lower:
            action = "http_request"

        return SecurityEvent(
            event_id=event_id,
            source_type="raw_syslog",
            src_ip=ips[0] if ips else None,
            dst_ip=ips[1] if len(ips) > 1 else None,
            username=user_match.group(1) if user_match else None,
            action=action,
            status=status,
            failed_attempts=5 if "failed" in lower else 0,
            raw_message=line,
        )
