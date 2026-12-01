# CloudSentinel — AI-Powered Cloud Threat Detection

A learning project that parses AWS CloudTrail management events, extracts behavioral features,
and uses Isolation Forest to flag unusual activity. FastAPI exposes the analysis and Streamlit
provides a small dashboard.

## Important limitations

- The included sample events are synthetic, not real attacks or AWS telemetry.
- Isolation Forest is an anomaly detector, not a supervised attack classifier.
- An anomaly is not proof of compromise. Validate alerts before responding.
- This demo does not automatically block users, change IAM policies, or remediate resources.
- CloudTrail Event History generally provides the recent 90 days of management events for
  supported regions; this starter fetcher requests a configurable recent time window.

## 1. Setup

Python 3.10+ is recommended.

```bash
python -m venv .venv
```

Windows:
```powershell
.venv\Scripts\activate
```

macOS/Linux:
```bash
source .venv/bin/activate
```

Install:
```bash
pip install -r requirements.txt
```

## 2. Run locally with synthetic data

Terminal 1:
```bash
uvicorn api:app --reload
```

Open `http://127.0.0.1:8000/docs` and call `GET /analyze?sample=true`.

Terminal 2:
```bash
streamlit run dashboard.py
```

The dashboard opens in your browser. Click **Analyze events**.

## 3. Connect to AWS CloudTrail

1. Configure AWS CLI credentials using `aws configure` or an AWS named profile.
2. Use an IAM identity with permission to call `cloudtrail:LookupEvents`.
3. In `api.py`, replace the sample analysis with the AWS ingestion flow below, or create
   a dedicated protected ingestion endpoint.
4. Never commit AWS access keys or secret keys to GitHub.

Example test from Python:
```python
from cloudsentinel.aws_ingest import fetch_cloudtrail_events
from cloudsentinel.processor import events_to_frame
from cloudsentinel.detector import ThreatDetector

events = fetch_cloudtrail_events(
    region="ap-south-1",
    lookback_hours=24,
    profile_name="default"
)
df = events_to_frame(events)
result = ThreatDetector().score(df)
print(result[["event_name", "username", "source_ip", "is_anomaly", "severity", "reason"]])
```

## Suggested next improvements

- Persist events and alerts in PostgreSQL or SQLite.
- Train and evaluate against labeled benign/malicious datasets; report precision, recall and F1.
- Add per-user baselines and time-window aggregation to reduce noisy alerts.
- Add authentication and authorization to the API/dashboard before exposing them.
- Add unit tests and CI with GitHub Actions.
- Add SNS/email notifications after validating alert quality.
