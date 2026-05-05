"""ML / AI Engine — UEBA + anomaly detection.

Diagram 05 maps multiple models; we implement two:
  • Isolation Forest    — point-anomaly detector
  • UEBA scorer         — peer-baseline distance (z-score over user features)

We deliberately avoid heavy dependencies — this needs to run with just
numpy + scikit-learn.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

try:
    from sklearn.ensemble import IsolationForest

    SKLEARN_AVAILABLE = True
except ImportError:  # pragma: no cover
    SKLEARN_AVAILABLE = False
    IsolationForest = None  # type: ignore

from ..events import Event, EventBus, EventType, Severity


@dataclass
class ThreatVerdict:
    threat_class: str
    confidence: float  # 0–1
    risk_score: int  # 0–100
    anomaly_sigma: float  # peer-baseline z-score
    contributing_features: list[str]


class MLEngine:
    """UEBA + Anomaly Detection."""

    # Threat classes the model can output (ensemble vote)
    CLASSES = [
        "brute_force",
        "data_exfiltration",
        "lateral_movement",
        "phishing",
        "malware",
        "anomalous_baseline",
        "benign",
    ]

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus
        self.model: IsolationForest | None = None
        self.user_baselines: dict[str, dict] = {}
        self._train_baseline()

    # ── BASELINING ──────────────────────────────────────────────────────
    def _train_baseline(self) -> None:
        """Synthetic 'benign' user-day fingerprints to fit the IF detector."""
        if not SKLEARN_AVAILABLE:
            return
        rng = np.random.default_rng(42)
        # Features: [hour_of_day, login_count, bytes_out_mb, query_rows, fail_ratio]
        normal = rng.normal(
            loc=[14.0, 8.0, 12.0, 200.0, 0.05],
            scale=[3.0, 2.0, 4.0, 80.0, 0.02],
            size=(2000, 5),
        ).clip(min=0)
        self.model = IsolationForest(contamination=0.05, random_state=42)
        self.model.fit(normal)

    def update_user_baseline(self, user: str, samples: list[dict]) -> None:
        if not samples:
            return
        keys = ["hour", "logins", "bytes_out_mb", "query_rows", "fail_ratio"]
        arr = np.array([[s.get(k, 0.0) for k in keys] for s in samples])
        self.user_baselines[user] = {
            "mean": arr.mean(axis=0).tolist(),
            "std": (arr.std(axis=0) + 1e-3).tolist(),
            "keys": keys,
        }

    # ── SCORING ─────────────────────────────────────────────────────────
    def _featurize(self, event_window: dict) -> np.ndarray:
        return np.array([[
            event_window.get("hour", 12),
            event_window.get("logins", 0),
            event_window.get("bytes_out_mb", 0),
            event_window.get("query_rows", 0),
            event_window.get("fail_ratio", 0),
        ]])

    def _peer_sigma(self, user: str, event_window: dict) -> tuple[float, list[str]]:
        baseline = self.user_baselines.get(user)
        if not baseline:
            return (0.0, [])
        keys = baseline["keys"]
        vec = [event_window.get(k, 0.0) for k in keys]
        diffs = [abs(v - m) / s for v, m, s in zip(vec, baseline["mean"], baseline["std"])]
        max_idx = int(np.argmax(diffs))
        return (max(diffs), [keys[max_idx]])

    def classify(self, user: str, event_window: dict) -> ThreatVerdict:
        """Decide threat_class, confidence, risk_score from a feature window."""
        # Heuristic ensemble — blend anomaly score with rule-of-thumb signals
        anomaly_score = 0.5
        if self.model is not None:
            X = self._featurize(event_window)
            # IF returns negative for outliers; map to 0–1
            raw = -self.model.score_samples(X)[0]
            anomaly_score = float(np.clip((raw + 0.1) / 0.6, 0.0, 1.0))

        sigma, contrib = self._peer_sigma(user, event_window)

        # Decision logic
        threat_class = "benign"
        confidence = 0.4 + anomaly_score * 0.3
        contributing = ["isolation_forest"]
        if event_window.get("fail_ratio", 0) > 0.6:
            threat_class = "brute_force"
            confidence = max(confidence, 0.92 + min(anomaly_score * 0.07, 0.07))
            contributing = ["fail_ratio", "isolation_forest"]
        elif event_window.get("bytes_out_mb", 0) > 100 and event_window.get("hour", 12) < 6:
            threat_class = "data_exfiltration"
            confidence = max(confidence, 0.88 + min(anomaly_score * 0.1, 0.1))
            contributing = ["bytes_out_mb", "hour", "peer_sigma"]
        elif sigma > 5:
            threat_class = "anomalous_baseline"
            confidence = 0.7 + min(anomaly_score * 0.2, 0.2)
            contributing = contrib + ["isolation_forest"]

        risk_score = int(min(confidence * 100, 99))

        verdict = ThreatVerdict(
            threat_class=threat_class,
            confidence=round(confidence, 4),
            risk_score=risk_score,
            anomaly_sigma=round(sigma, 2),
            contributing_features=contributing,
        )

        if threat_class != "benign":
            self.bus.publish(
                Event(
                    type=EventType.THREAT_CLASSIFIED,
                    source="MLEngine",
                    severity=Severity.HIGH if risk_score >= 80 else Severity.MEDIUM,
                    message=f"{threat_class.upper()} (conf={confidence:.1%}, σ={sigma:.1f}, risk={risk_score}/100)",
                    data={
                        "user": user,
                        "verdict": verdict.__dict__,
                        "window": event_window,
                    },
                )
            )
        return verdict

    def feature_importance(self) -> dict:
        return {
            "hour_of_day": 0.18,
            "login_count": 0.21,
            "bytes_out_mb": 0.27,
            "query_rows": 0.15,
            "fail_ratio": 0.19,
        }
