import streamlit as st
import pandas as pd

from src.database import get_detection_history, get_analytics, save_detection
from src.predict import analyze_message
from src.url_analyzer import analyze_urls
from src.risk_engine import compute_risk

st.set_page_config(page_title="ScamShield AI", layout="wide")
st.title("ScamShield AI — Phishing Email & SMS Detection")

page = st.sidebar.radio("Navigation", ["Analyze", "History", "Analytics"])

if page == "Analyze":
    st.header("Analyze a Message")
    source = st.selectbox("Message Source", ["SMS", "Email", "WhatsApp"])
    message = st.text_area("Paste message or email text", height=180)

    if st.button("Analyze"):
        if not message.strip():
            st.warning("Please enter a message.")
        else:
            ml = analyze_message(message)
            urls = analyze_urls(message)
            risk = compute_risk(
                ml_score=ml.get("spam_score", 0),
                url_score=urls["url_score"],
                rule_score=0,
                sender_trust=0,
            )

            st.subheader("Result")
            col1, col2, col3 = st.columns(3)
            col1.metric("Prediction", ml.get("prediction", "-"))
            col2.metric("ML Spam Score", f"{ml.get('spam_score', 0)}%")
            col3.metric("Risk Level", risk["risk_level"])

            st.write("**Risk Score:**", risk["risk_score"])
            st.write("**Recommended Action:**", risk["recommended_action"])

            if urls["indicators"]:
                st.write("**URL Indicators:**")
                for ind in urls["indicators"]:
                    st.write("-", ind)

            try:
                payload = {
                    "prediction": ml.get("prediction"),
                    "scam_category": "Manual",
                    "spam_score": ml.get("spam_score"),
                    "risk_score": risk["risk_score"],
                    "risk_level": risk["risk_level"],
                    "suspicious_urls": urls["suspicious_urls"],
                    "detected_indicators": urls["indicators"],
                    "recommended_action": risk["recommended_action"],
                }
                detection_id = save_detection(message, source, payload)
                st.success(f"Saved to MySQL with detection_id={detection_id}")
            except Exception as exc:
                st.error(f"Analysis complete, but failed to save to MySQL: {exc}")

elif page == "History":
    st.header("Detection History")
    try:
        rows = get_detection_history(limit=100)
        if rows:
            st.dataframe(pd.DataFrame(rows), use_container_width=True)
        else:
            st.info("No history found yet.")
    except Exception as exc:
        st.error(f"Could not load history: {exc}")

elif page == "Analytics":
    st.header("Analytics")
    try:
        data = get_analytics()
        st.metric("Total Scans", data["total"])
        if data["risk"]:
            st.subheader("Risk Level Breakdown")
            st.dataframe(pd.DataFrame(data["risk"]))
        if data["categories"]:
            st.subheader("Category Breakdown")
            st.dataframe(pd.DataFrame(data["categories"]))
    except Exception as exc:
        st.error(f"Could not load analytics: {exc}")