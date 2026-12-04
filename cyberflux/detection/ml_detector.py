"""ML-based threat detector with per-sample feature attribution explainability."""

from __future__ import annotations

import ipaddress
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from cyberflux.schemas import FeatureContribution, SecurityEvent

CLASSES = [
    "Benign",
    "Brute_Force_Auth",
    "Remote_Execution_CredDump",
    "C2_Exfiltration",
    "Exploit_CVE_Injection",
]

FEATURE_NAMES = [
    "failed_attempts",
    "is_external_src",
    "is_external_dst",
    "dst_port_risk",
    "bytes_out_log10",
    "exfil_ratio",
    "is_off_hours",
    "status_risk",
    "payload_keyword_risk",
    "auth_keyword_risk",
]

_HIGH_RISK_PORTS = {22, 23, 3389, 445, 1389, 1099, 8080, 8443, 4444}
_PAYLOAD_KEYWORDS = (
    "curl",
    "bash",
    "mimikatz",
    "jndi",
    "ldap://",
    "rmi://",
    "cve-",
    "exploit",
    "payload",
    "cobalt",
    "beacon",
    "exfil",
    "powershell",
)
_AUTH_KEYWORDS = ("failed password", "invalid user", "brute force", "ssh2", "unauthorized")


def _is_external_ip(ip: str | None) -> float:
    if not ip:
        return 0.0
    try:
        addr = ipaddress.ip_address(ip)
        return 0.0 if (addr.is_private or addr.is_loopback) else 1.0
    except ValueError:
        return 0.0


def extract_features(event: SecurityEvent) -> np.ndarray:
    """Convert a SecurityEvent into a fixed 10-dimensional numerical feature vector."""
    msg = event.raw_message.lower()
    failed = float(min(event.failed_attempts, 100))
    ext_src = _is_external_ip(event.src_ip)
    ext_dst = _is_external_ip(event.dst_ip)
    port_risk = 1.0 if (event.dst_port in _HIGH_RISK_PORTS) else 0.0
    bytes_out_log = math.log10(max(1, event.bytes_out))
    exfil_ratio = float(event.bytes_out) / float(max(1, event.bytes_in))
    exfil_ratio_capped = min(exfil_ratio, 1000.0)
    hour = event.timestamp.hour
    off_hours = 1.0 if (hour < 6 or hour >= 22) else 0.0
    status_lower = event.status.lower()
    status_risk = 1.0 if status_lower in {"failed", "alert", "blocked"} else (
        0.5 if status_lower == "allowed" and any(k in msg for k in _PAYLOAD_KEYWORDS) else 0.0
    )
    payload_kw = float(sum(1 for kw in _PAYLOAD_KEYWORDS if kw in msg))
    auth_kw = float(sum(1 for kw in _AUTH_KEYWORDS if kw in msg))

    return np.array(
        [
            failed,
            ext_src,
            ext_dst,
            port_risk,
            bytes_out_log,
            exfil_ratio_capped,
            off_hours,
            status_risk,
            payload_kw,
            auth_kw,
        ],
        dtype=np.float64,
    )


def _generate_training_data(seed: int = 42, n_per_class: int = 350) -> Tuple[np.ndarray, np.ndarray]:
    """Generate realistic calibrated telemetry samples across 5 threat classes."""
    rng = np.random.default_rng(seed)
    xs: List[np.ndarray] = []
    ys: List[int] = []

    for _ in range(n_per_class):
        # 0: Benign
        xs.append([
            rng.integers(0, 2),
            0.0,
            0.0,
            rng.choice([0.0, 1.0], p=[0.85, 0.15]),
            rng.uniform(2.0, 4.2),
            rng.uniform(0.1, 3.0),
            rng.choice([0.0, 1.0], p=[0.85, 0.15]),
            0.0,
            0.0,
            0.0,
        ])
        ys.append(0)

        # 1: Brute_Force_Auth
        xs.append([
            rng.integers(5, 60),
            1.0,
            0.0,
            1.0,
            rng.uniform(2.3, 3.8),
            rng.uniform(0.1, 2.0),
            rng.choice([0.0, 1.0], p=[0.3, 0.7]),
            1.0,
            0.0,
            rng.integers(1, 4),
        ])
        ys.append(1)

        # 2: Remote_Execution_CredDump
        xs.append([
            rng.integers(0, 3),
            rng.choice([0.0, 1.0], p=[0.6, 0.4]),
            1.0,
            rng.choice([0.0, 1.0], p=[0.4, 0.6]),
            rng.uniform(4.5, 6.8),
            rng.uniform(15.0, 250.0),
            rng.choice([0.0, 1.0], p=[0.3, 0.7]),
            1.0,
            rng.integers(2, 5),
            0.0,
        ])
        ys.append(2)

        # 3: C2_Exfiltration
        xs.append([
            0.0,
            0.0,
            1.0,
            1.0,
            rng.uniform(5.8, 7.6),
            rng.uniform(80.0, 800.0),
            rng.choice([0.0, 1.0], p=[0.25, 0.75]),
            1.0,
            rng.integers(1, 4),
            0.0,
        ])
        ys.append(3)

        # 4: Exploit_CVE_Injection
        xs.append([
            rng.integers(0, 10),
            1.0,
            0.0,
            1.0,
            rng.uniform(2.5, 4.7),
            rng.uniform(0.2, 5.0),
            rng.choice([0.0, 1.0], p=[0.5, 0.5]),
            rng.choice([0.5, 1.0], p=[0.4, 0.6]),
            rng.integers(2, 6),
            0.0,
        ])
        ys.append(4)

    return np.array(xs, dtype=np.float64), np.array(ys, dtype=np.int64)


class MLThreatDetector:
    """Dual-mode threat classifier: real UNSW-NB15 NetFlow RandomForest + telemetry classifier with XAI."""

    def __init__(
        self,
        anomaly_threshold: float = 0.55,
        unsw_model_path: str | Path = "data/models/unsw_rf_model.joblib",
    ) -> None:
        self.anomaly_threshold = anomaly_threshold
        self.model = RandomForestClassifier(
            n_estimators=160,
            max_depth=10,
            random_state=42,
            class_weight="balanced",
        )
        X, y = _generate_training_data()
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        self.model.fit(X_train, y_train)
        self.baseline = X_train[y_train == 0].mean(axis=0)
        self._eval_metrics = self._compute_eval_metrics(X_test, y_test)

        self.unsw_bundle: Optional[Dict[str, Any]] = None
        model_file = Path(unsw_model_path)
        if not model_file.is_absolute():
            model_file = Path(__file__).resolve().parent.parent.parent / model_file
        if model_file.exists():
            self.unsw_bundle = joblib.load(model_file)
            # Avoid joblib thread-pool overhead / OpenMP contention during single-row inference
            self.unsw_bundle["model"].n_jobs = 1

    def _compute_eval_metrics(self, X_test: np.ndarray, y_test: np.ndarray) -> Dict[str, float]:
        preds = self.model.predict(X_test)
        return {
            "accuracy": round(float((preds == y_test).mean()), 4),
            "macro_f1": round(float(f1_score(y_test, preds, average="macro")), 4),
            "macro_precision": round(float(precision_score(y_test, preds, average="macro")), 4),
            "macro_recall": round(float(recall_score(y_test, preds, average="macro")), 4),
        }

    def get_benchmark_metrics(self) -> Dict[str, Any]:
        metrics: Dict[str, Any] = dict(self._eval_metrics)
        if self.unsw_bundle is not None:
            metrics["unsw_nb15"] = self.unsw_bundle["metrics"]
        return metrics

    def get_unsw_metrics(self) -> Optional[Dict[str, Any]]:
        if self.unsw_bundle is None:
            return None
        return self.unsw_bundle["metrics"]

    def predict(self, event: SecurityEvent) -> Tuple[bool, float, str, float, List[FeatureContribution]]:
        if self.unsw_bundle is not None and {"sbytes", "dbytes", "sttl", "proto"} <= event.metadata.keys():
            return self._predict_unsw(event)

        vec = extract_features(event)
        probs = self.model.predict_proba(vec.reshape(1, -1))[0]
        benign_prob = float(probs[0])
        threat_score = round(1.0 - benign_prob, 4)

        best_idx = int(np.argmax(probs))
        # If total threat score crosses threshold while Benign slightly leads a tie, pick highest attack class
        if threat_score >= self.anomaly_threshold and best_idx == 0:
            attack_probs = probs[1:]
            best_idx = int(np.argmax(attack_probs)) + 1

        predicted_category = CLASSES[best_idx]
        is_malicious = threat_score >= self.anomaly_threshold and predicted_category != "Benign"
        confidence = round(float(probs[best_idx]), 4)

        contributions = self._explain_sample(vec, threat_score)
        return is_malicious, threat_score, predicted_category, confidence, contributions

    def _predict_unsw(self, event: SecurityEvent) -> Tuple[bool, float, str, float, List[FeatureContribution]]:
        assert self.unsw_bundle is not None
        clf: RandomForestClassifier = self.unsw_bundle["model"]
        encoder = self.unsw_bundle["encoder"]
        feature_cols: List[str] = self.unsw_bundle["feature_cols"]
        cat_cols: List[str] = self.unsw_bundle["cat_cols"]
        num_cols: List[str] = self.unsw_bundle["num_cols"]
        normal_baseline: np.ndarray = self.unsw_bundle["normal_baseline"]

        row: Dict[str, Any] = {}
        for col in cat_cols:
            val = event.metadata.get(col)
            row[col] = "-" if val in (None, "") else str(val)
        for col in num_cols:
            try:
                row[col] = float(event.metadata.get(col) or 0.0)
            except (TypeError, ValueError):
                row[col] = 0.0

        df_row = pd.DataFrame([row], columns=feature_cols)
        df_row[cat_cols] = encoder.transform(df_row[cat_cols])
        vec = df_row.to_numpy(dtype=np.float32)[0]

        # Batch full vector + 12 masked baseline perturbations into one predict_proba call for speed
        importances = clf.feature_importances_
        top_feat_indices = np.argsort(importances)[::-1][:12]
        batch = [vec]
        for idx in top_feat_indices:
            masked = vec.copy()
            masked[int(idx)] = normal_baseline[int(idx)]
            batch.append(masked)

        all_probs = clf.predict_proba(np.vstack(batch))
        probs = all_probs[0]
        classes = list(clf.classes_)
        normal_idx = classes.index("Normal")
        threat_score = round(1.0 - float(probs[normal_idx]), 4)

        best_idx = int(np.argmax(probs))
        if threat_score >= self.anomaly_threshold and best_idx == normal_idx:
            attack_probs = probs.copy()
            attack_probs[normal_idx] = -1.0
            best_idx = int(np.argmax(attack_probs))

        best_cat = str(classes[best_idx])
        is_malicious = threat_score >= self.anomaly_threshold and best_cat != "Normal"
        predicted_category = "Benign" if best_cat == "Normal" else f"UNSW_{best_cat}"
        confidence = round(float(probs[best_idx]), 4)

        deltas: List[FeatureContribution] = []
        for pos, idx in enumerate(top_feat_indices, start=1):
            masked_probs = all_probs[pos]
            masked_threat = 1.0 - float(masked_probs[normal_idx])
            contrib = round(threat_score - masked_threat, 4)
            deltas.append(
                FeatureContribution(
                    feature=feature_cols[int(idx)],
                    value=round(float(vec[int(idx)]), 4),
                    contribution=contrib,
                    direction="increases_risk" if contrib >= 0 else "reduces_risk",
                )
            )
        deltas.sort(key=lambda c: abs(c.contribution), reverse=True)
        return is_malicious, threat_score, predicted_category, confidence, deltas[:10]

    def _explain_sample(self, vec: np.ndarray, full_threat_score: float) -> List[FeatureContribution]:
        """Compute marginal leave-to-baseline threat score delta for each feature."""
        deltas: List[FeatureContribution] = []
        for idx, name in enumerate(FEATURE_NAMES):
            masked = vec.copy()
            masked[idx] = self.baseline[idx]
            masked_probs = self.model.predict_proba(masked.reshape(1, -1))[0]
            masked_threat = 1.0 - float(masked_probs[0])
            contrib = round(full_threat_score - masked_threat, 4)
            deltas.append(
                FeatureContribution(
                    feature=name,
                    value=round(float(vec[idx]), 4),
                    contribution=contrib,
                    direction="increases_risk" if contrib >= 0 else "reduces_risk",
                )
            )
        deltas.sort(key=lambda c: abs(c.contribution), reverse=True)
        return deltas
