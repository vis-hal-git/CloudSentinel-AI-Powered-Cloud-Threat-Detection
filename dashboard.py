import streamlit as st
import pandas as pd
import requests

st.set_page_config(page_title="CloudSentinel", page_icon="🛡️", layout="wide")
st.title("🛡️ CloudSentinel")
st.caption("Cloud activity anomaly detection — demo dashboard")

api_url = st.sidebar.text_input("API URL", "http://localhost:8000")
if st.button("Analyze events", type="primary"):
    try:
        response = requests.get(f"{api_url}/analyze", params={"sample": "true"}, timeout=30)
        response.raise_for_status()
        payload = response.json()
        df = pd.DataFrame(payload["events"])

        c1, c2, c3 = st.columns(3)
        c1.metric("Events analyzed", payload["total_events"])
        c2.metric("Anomalies flagged", payload["anomalies"])
        c3.metric("High severity", int((df["severity"] == "High").sum()) if not df.empty else 0)

        if not df.empty:
            st.subheader("Flagged activity")
            flagged = df[df["is_anomaly"] == True]
            st.dataframe(
                flagged[["event_time", "event_name", "username", "source_ip",
                         "severity", "reason", "anomaly_score"]],
                use_container_width=True
            )
            st.subheader("All analyzed events")
            st.dataframe(df, use_container_width=True)
            st.bar_chart(df["severity"].value_counts())
    except requests.RequestException as exc:
        st.error(f"Could not reach API: {exc}")
