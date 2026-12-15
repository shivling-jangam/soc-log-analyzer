"""Streamlit dashboard:  streamlit run app.py"""
import streamlit as st

from detector import parse_file, parse_lines, parse_windows_csv, run_all
from ml_anomaly import detect_anomalies

st.set_page_config(page_title="SOC Log Analyzer", page_icon="🛡️", layout="wide")
st.title("🛡️ SOC Log Analyzer – Threat Detection")

st.sidebar.header("Input")
src = st.sidebar.radio("Log source", ["Linux SSH (auth.log)", "Windows Security (CSV)"])
is_win = src.startswith("Windows")
up = st.sidebar.file_uploader("Upload your log" , type=["csv"] if is_win else ["log", "txt"])
year = st.sidebar.number_input("Log year (Linux only)", 2000, 2100, 2026)

st.sidebar.header("Rule settings")
threshold = st.sidebar.slider("Failed-login threshold", 3, 30, 5)
window = st.sidebar.slider("Time window (minutes)", 1, 30, 5)
min_users = st.sidebar.slider("Spraying: min distinct users", 3, 20, 5)
st.sidebar.header("ML settings")
contamination = st.sidebar.slider("Expected anomaly share", 0.01, 0.20, 0.05, 0.01)

if is_win:
    df = parse_windows_csv(up if up else "data/sample_windows_events.csv")
else:
    df = parse_lines(up.getvalue().decode(errors="ignore").splitlines(), int(year)) if up \
        else parse_file("data/sample_auth.log", int(year))
if not up:
    st.info("Showing bundled sample data. Upload your own log in the sidebar.")

alerts = run_all(df, threshold, window, min_users)
ml = detect_anomalies(df, contamination)

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Events parsed", len(df))
c2.metric("Failed logins", int((df.event == "FAILED").sum()))
c3.metric("Successful logins", int((df.event == "SUCCESS").sum()))
c4.metric("Rule alerts", len(alerts))
c5.metric("ML anomalies", int(ml.is_anomaly.sum()))

tab1, tab2, tab3 = st.tabs(["🚨 Rule-based alerts", "🤖 ML anomalies", "📊 Charts"])
with tab1:
    if alerts.empty:
        st.success("No suspicious activity detected with current settings.")
    else:
        st.dataframe(alerts, use_container_width=True)
        st.download_button("Download alerts CSV", alerts.to_csv(index=False), "alerts.csv")
with tab2:
    st.caption("Isolation Forest flags IP-windows whose behaviour differs from the rest. "
               "'reason' = the feature that is most unusual.")
    st.dataframe(ml[ml.is_anomaly], use_container_width=True)
    with st.expander("All IP-windows with scores"):
        st.dataframe(ml, use_container_width=True)
with tab3:
    left, right = st.columns(2)
    with left:
        st.subheader("Top attacking IPs (failed logins)")
        st.bar_chart(df[df.event == "FAILED"]["ip"].value_counts().head(10))
    with right:
        st.subheader("Failed logins over time")
        f = df[df.event == "FAILED"]
        if not f.empty:
            st.line_chart(f.set_index("time").resample("5min").size())
