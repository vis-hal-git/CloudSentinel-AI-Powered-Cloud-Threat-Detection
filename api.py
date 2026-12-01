from fastapi import FastAPI, HTTPException
from cloudsentinel.service import analyze

app = FastAPI(
    title="CloudSentinel API",
    description="CloudTrail event anomaly detection demo",
    version="1.0.0"
)

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/analyze")
def analyze_events(sample: bool = True):
    try:
        df = analyze(use_sample=sample)
        records = df.fillna("").to_dict(orient="records")
        # Convert numpy/pandas scalar values to JSON-safe Python values.
        clean = []
        for record in records:
            clean.append({
                k: (v.item() if hasattr(v, "item") else v)
                for k, v in record.items()
            })
        return {
            "total_events": len(clean),
            "anomalies": sum(bool(x["is_anomaly"]) for x in clean),
            "events": clean
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
