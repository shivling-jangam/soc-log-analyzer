"""Unsupervised anomaly detection (Isolation Forest) on per-IP login behaviour.

Idea: instead of fixed rules ("5 failures = alert"), learn what 'normal' looks like and
flag IP-windows that behave very differently. Works on the common schema
(time, event, user, ip) so it supports both Linux and Windows logs.
"""
import pandas as pd
from sklearn.ensemble import IsolationForest

FEATURES = ["total", "failed", "success", "distinct_users", "fail_ratio"]


def build_features(df, window="10min"):
    """One row per (ip, time-window) with behavioural features."""
    if df.empty:
        return pd.DataFrame(columns=["ip", "window_start"] + FEATURES)
    d = df.copy()
    d["is_fail"] = (d.event == "FAILED").astype(int)
    d["is_ok"] = (d.event == "SUCCESS").astype(int)
    g = d.groupby(["ip", pd.Grouper(key="time", freq=window)])
    feats = g.agg(total=("event", "size"), failed=("is_fail", "sum"),
                  success=("is_ok", "sum"), distinct_users=("user", "nunique")).reset_index()
    feats = feats[feats.total > 0].rename(columns={"time": "window_start"})
    feats["fail_ratio"] = feats["failed"] / feats["total"]
    return feats.reset_index(drop=True)


def detect_anomalies(df, contamination=0.05, window="10min", random_state=42):
    """Return feature table + anomaly_score (higher = weirder), is_anomaly, reason."""
    feats = build_features(df, window)
    if len(feats) < 10:  # too little data to learn from
        feats["anomaly_score"], feats["is_anomaly"], feats["reason"] = 0.0, False, ""
        return feats
    model = IsolationForest(n_estimators=200, contamination=contamination,
                            random_state=random_state)
    X = feats[FEATURES]
    model.fit(X)
    feats["anomaly_score"] = (-model.score_samples(X)).round(3)
    feats["is_anomaly"] = model.predict(X) == -1
    # Simple explanation: which feature is furthest from the average (z-score)?
    z = (X - X.mean()) / X.std().replace(0, 1)
    feats["reason"] = z.idxmax(axis=1).where(feats.is_anomaly, "")
    return feats.sort_values("anomaly_score", ascending=False).reset_index(drop=True)
