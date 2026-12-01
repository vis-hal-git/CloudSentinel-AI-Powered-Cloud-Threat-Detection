from datetime import datetime, timezone
import pandas as pd

SUSPICIOUS_EVENTS = {
    "ConsoleLogin", "CreateAccessKey", "DeleteTrail",
    "StopLogging", "PutBucketPolicy", "AuthorizeSecurityGroupIngress",
    "CreateLoginProfile", "UpdateAssumeRolePolicy"
}

def normalize_event(event: dict) -> dict:
    """Convert a CloudTrail event into a consistent, model-friendly row."""
    identity = event.get("userIdentity") or {}
    session = identity.get("sessionContext") or {}
    session_issuer = session.get("sessionIssuer") or {}
    source_ip = event.get("sourceIPAddress", "unknown")
    event_time = event.get("eventTime")

    return {
        "event_time": event_time,
        "event_name": event.get("eventName", "unknown"),
        "event_source": event.get("eventSource", "unknown"),
        "username": (
            identity.get("userName")
            or session_issuer.get("userName")
            or identity.get("principalId")
            or identity.get("type", "unknown")
        ),
        "user_type": identity.get("type", "unknown"),
        "source_ip": source_ip,
        "aws_region": event.get("awsRegion", "unknown"),
        "error_code": event.get("errorCode", ""),
        "user_agent": event.get("userAgent", ""),
        "read_only": bool(event.get("readOnly", False)),
        "suspicious_event_name": int(event.get("eventName") in SUSPICIOUS_EVENTS),
    }

def events_to_frame(events: list[dict]) -> pd.DataFrame:
    rows = [normalize_event(e) for e in events]
    df = pd.DataFrame(rows)
    if df.empty:
        return df

    parsed = pd.to_datetime(df["event_time"], errors="coerce", utc=True)
    df["hour"] = parsed.dt.hour.fillna(0).astype(int)
    df["day_of_week"] = parsed.dt.dayofweek.fillna(0).astype(int)
    df["has_error"] = df["error_code"].fillna("").ne("").astype(int)
    df["is_root"] = df["user_type"].eq("Root").astype(int)
    df["is_unknown_ip"] = df["source_ip"].isin(["unknown", ""]).astype(int)
    return df
