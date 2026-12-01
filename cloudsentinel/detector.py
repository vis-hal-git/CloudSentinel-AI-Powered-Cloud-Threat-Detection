import pandas as pd
from sklearn.ensemble import IsolationForest

FEATURES = [
    "hour", "day_of_week", "has_error", "is_root",
    "is_unknown_ip", "suspicious_event_name"
]

class ThreatDetector:
    """
    Unsupervised anomaly detector.
    Important: anomaly != confirmed attack. Review alerts before taking action.
    """
    def __init__(self, contamination: float = 0.12, random_state: int = 42):
        self.model = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=random_state
        )

    def score(self, frame: pd.DataFrame) -> pd.DataFrame:
        if frame.empty:
            return frame.copy()

        data = frame.copy()
        x = data[FEATURES].fillna(0)
        self.model.fit(x)
        data["anomaly_score"] = self.model.decision_function(x)
        data["is_anomaly"] = (self.model.predict(x) == -1)
        data["severity"] = data.apply(self._severity, axis=1)
        data["reason"] = data.apply(self._reason, axis=1)
        return data.sort_values(
            ["is_anomaly", "anomaly_score"],
            ascending=[False, True]
        )

    @staticmethod
    def _severity(row) -> str:
        if not row["is_anomaly"]:
            return "Low"
        if row["suspicious_event_name"] or row["is_root"] or row["has_error"]:
            return "High"
        return "Medium"

    @staticmethod
    def _reason(row) -> str:
        reasons = []
        if row["suspicious_event_name"]:
            reasons.append("sensitive AWS API event")
        if row["is_root"]:
            reasons.append("root account activity")
        if row["has_error"]:
            reasons.append("failed API request")
        if row["is_unknown_ip"]:
            reasons.append("unknown source IP")
        return ", ".join(reasons) if reasons else (
            "unusual pattern compared with events in this batch"
            if row["is_anomaly"] else "no anomaly detected"
        )
