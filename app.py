from pathlib import Path
import io
import json
import pandas as pd
import matplotlib.pyplot as plt
import streamlit as st

from webapp_core import load_models, predict_traffic, BASE_DIR

st.set_page_config(page_title="SENTINEL-X AI | Network Defence", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"] { font-family: 'Manrope', sans-serif; }
.stApp { background: radial-gradient(circle at 85% 0%, #102b3a 0, #0a1420 36%, #080e18 75%); color: #edf5f7; }
.block-container { padding-top: 1.7rem; max-width: 1450px; }
[data-testid="stSidebar"] { background: #0b1723; border-right: 1px solid #203544; }
[data-testid="stMetric"] { background: linear-gradient(145deg,#142938,#101d2a); border: 1px solid #244354; padding: 17px 18px; border-radius: 14px; }
[data-testid="stMetricLabel"] { color: #a8c0ca !important; }
[data-testid="stMetricValue"] { color: #f4fbfd !important; }
.panel { background: linear-gradient(145deg,rgba(19,39,53,.95),rgba(13,27,39,.95)); border: 1px solid #254456; padding: 18px 20px; border-radius: 16px; margin-bottom: 14px; }
.eyebrow { color:#55d6be; letter-spacing:.16em; font-size:.72rem; font-weight:800; }
.hero-title { font-size:2.35rem; line-height:1.08; font-weight:800; margin:.25rem 0 .45rem; color:#f4fbfd; }
.hero-copy { color:#a9c2cc; font-size:1rem; }
.pill { display:inline-block; border:1px solid #286d68; color:#75ead3; background:#10342f; padding:5px 10px; border-radius:99px; font-size:.75rem; font-weight:700; }
.small-muted { color:#9db4bf; font-size:.86rem; }
div.stButton > button, div.stDownloadButton > button { border-radius:10px; border:1px solid #3bbda8; background:#147d72; color:white; font-weight:700; }
div.stButton > button:hover, div.stDownloadButton > button:hover { background:#1b9a89; border-color:#66e2ca; color:white; }
[data-testid="stDataFrame"] { border:1px solid #294657; border-radius:12px; }
hr { border-color:#294354; }
</style>
""", unsafe_allow_html=True)

@st.cache_resource
def get_models():
    return load_models()

@st.cache_data
def load_demo_data():
    path = BASE_DIR / "network_traffic_data.csv"
    return pd.read_csv(path) if path.exists() else None

with st.sidebar:
    st.markdown("<div class='eyebrow'>DEFENSIVE CYBER ANALYTICS</div>", unsafe_allow_html=True)
    st.markdown("## 🛡️ SENTINEL-X AI")
    st.caption("Network Intrusion & Anomaly Detection")
    page = st.radio("NAVIGATION", ["Overview", "Analyze Traffic", "Model Insights", "About Project"], label_visibility="visible")
    st.divider()
    st.markdown("<span class='pill'>LOCAL DEMO</span>", unsafe_allow_html=True)
    st.caption("Academic prototype • Simulated sample data")

try:
    rf_model, isolation_model = get_models()
except Exception as exc:
    st.error(f"Unable to load trained models: {exc}")
    st.stop()

if page == "Overview":
    st.markdown("<div class='eyebrow'>SECURITY OPERATIONS • MACHINE LEARNING</div>", unsafe_allow_html=True)
    st.markdown("<div class='hero-title'>Network activity, made<br>easier to investigate.</div>", unsafe_allow_html=True)
    st.markdown("<div class='hero-copy'>SENTINEL-X AI combines supervised attack classification with unsupervised anomaly detection to help review network-flow records.</div>", unsafe_allow_html=True)
    st.write("")
    demo = load_demo_data()
    if demo is not None:
        with st.spinner("Running the trained models on the included demonstration dataset…"):
            demo_results, demo_suspicious, demo_info = predict_traffic(demo, rf_model, isolation_model)
        total = len(demo_results)
        attacks = int((demo_results["RF_Prediction"] == "Attack").sum())
        anomalies = int((demo_results["IF_Prediction"] == "Anomaly").sum())
        suspicious_count = int(demo_results["Suspicious"].sum())
        c1,c2,c3,c4 = st.columns(4)
        c1.metric("Flows analyzed", f"{total:,}")
        c2.metric("RF attack predictions", f"{attacks:,}")
        c3.metric("IF anomalies", f"{anomalies:,}")
        c4.metric("Combined flagged", f"{suspicious_count:,}")
        left,right = st.columns([1.15,1])
        with left:
            st.markdown("<div class='panel'><b>Traffic class distribution</b><div class='small-muted'>Included simulated demonstration records</div></div>", unsafe_allow_html=True)
            if "Label" in demo_results.columns:
                counts = demo_results["Label"].value_counts()
                fig, ax = plt.subplots(figsize=(7,3.4)); fig.patch.set_facecolor('#132735'); ax.set_facecolor('#132735')
                counts.plot(kind="bar", ax=ax, color=["#39c6ad" if x=="Normal" else "#e58b63" for x in counts.index])
                ax.tick_params(colors="#d7e8ed"); ax.set_xlabel("Traffic category", color="#d7e8ed"); ax.set_ylabel("Records", color="#d7e8ed"); ax.set_title("Simulated network traffic", color="white")
                for spine in ax.spines.values(): spine.set_color('#355365')
                st.pyplot(fig, use_container_width=True); plt.close(fig)
        with right:
            st.markdown("<div class='panel'><b>Detection summary</b><div class='small-muted'>Model outputs on the included sample</div></div>", unsafe_allow_html=True)
            summary = pd.DataFrame({"Result":["RF: Normal","RF: Attack","IF: Normal","IF: Anomaly"],"Records":[int((demo_results.RF_Prediction=="Normal").sum()),attacks,int((demo_results.IF_Prediction=="Normal").sum()),anomalies]})
            st.dataframe(summary, hide_index=True, use_container_width=True)
            st.info("A flagged record is a model-generated lead for review, not proof of a cyberattack.")
        st.markdown("### Recent flagged records")
        st.dataframe(demo_suspicious.head(8), use_container_width=True, hide_index=True)
        st.download_button("⬇ Download demonstration results", demo_results.to_csv(index=False).encode("utf-8"), "network_intrusion_results.csv", "text/csv")
    else:
        st.warning("The demonstration CSV was not found. Open Analyze Traffic and upload a compatible CSV.")

elif page == "Analyze Traffic":
    st.markdown("<div class='eyebrow'>MODEL INFERENCE</div><div class='hero-title'>Analyze network traffic</div>", unsafe_allow_html=True)
    st.markdown("Upload a CSV with the same flow features used to train the models, or run the included sample dataset.")
    uploaded = st.file_uploader("Upload network traffic CSV", type=["csv"], help="Required: 11 numeric flow features and Protocol (TCP/UDP/ICMP), or the three one-hot protocol columns.")
    use_demo = st.checkbox("Use the included simulated sample dataset", value=uploaded is None)
    source = None
    if uploaded is not None and not use_demo:
        try: source = pd.read_csv(uploaded)
        except Exception as exc: st.error(f"Could not read CSV: {exc}")
    elif use_demo:
        source = load_demo_data()
        if source is None: st.error("Included sample dataset is missing.")
    if source is not None:
        st.markdown("#### Input preview")
        st.caption(f"{len(source):,} input rows • {len(source.columns)} columns")
        st.dataframe(source.head(8), use_container_width=True, hide_index=True)
        if st.button("▶ Run SENTINEL-X analysis", type="primary", use_container_width=True):
            with st.spinner("Cleaning records and running both trained ML models…"):
                try:
                    results, suspicious, info = predict_traffic(source, rf_model, isolation_model)
                    st.session_state["analysis_results"] = results
                    st.session_state["analysis_suspicious"] = suspicious
                    st.session_state["analysis_info"] = info
                except Exception as exc:
                    st.error(f"Analysis could not be completed: {exc}")
                    st.stop()
    if "analysis_results" in st.session_state:
        results = st.session_state["analysis_results"]
        suspicious = st.session_state["analysis_suspicious"]
        info = st.session_state["analysis_info"]
        st.divider(); st.markdown("### Analysis results")
        c1,c2,c3,c4 = st.columns(4)
        c1.metric("Analyzed", f"{len(results):,}")
        c2.metric("RF attack", f"{int((results.RF_Prediction=='Attack').sum()):,}")
        c3.metric("IF anomaly", f"{int((results.IF_Prediction=='Anomaly').sum()):,}")
        c4.metric("Combined suspicious", f"{len(suspicious):,}")
        st.caption(f"Cleaning: {info['input_rows']:,} input rows → {info['rows_analyzed']:,} analyzed; {info['duplicate_rows_removed']} duplicates removed; {info['missing_or_invalid_rows_removed']} rows removed for missing/invalid values.")
        tab1,tab2,tab3 = st.tabs(["All predictions", "Flagged records", "Visual summary"])
        with tab1:
            st.dataframe(results, use_container_width=True, hide_index=True)
            st.download_button("Download all predictions CSV", results.to_csv(index=False).encode("utf-8"), "network_intrusion_results.csv", "text/csv")
        with tab2:
            st.dataframe(suspicious, use_container_width=True, hide_index=True)
            st.download_button("Download suspicious traffic CSV", suspicious.to_csv(index=False).encode("utf-8"), "suspicious_traffic_report.csv", "text/csv")
        with tab3:
            a,b = st.columns(2)
            with a:
                fig,ax=plt.subplots(figsize=(6,3.5)); fig.patch.set_facecolor('#132735'); ax.set_facecolor('#132735')
                results["RF_Prediction"].value_counts().plot(kind="bar",ax=ax,color=["#39c6ad","#e58b63"])
                ax.set_title("Random Forest predictions",color="white"); ax.tick_params(colors="#d7e8ed"); ax.set_ylabel("Records",color="#d7e8ed")
                st.pyplot(fig,use_container_width=True); plt.close(fig)
            with b:
                fig,ax=plt.subplots(figsize=(6,3.5)); fig.patch.set_facecolor('#132735'); ax.set_facecolor('#132735')
                ax.hist(results["Anomaly_Score"],bins=35,color="#54c9b2",alpha=.9)
                ax.set_title("Isolation Forest anomaly scores",color="white"); ax.set_xlabel("Higher = more unusual",color="#d7e8ed"); ax.set_ylabel("Records",color="#d7e8ed"); ax.tick_params(colors="#d7e8ed")
                st.pyplot(fig,use_container_width=True); plt.close(fig)

elif page == "Model Insights":
    st.markdown("<div class='eyebrow'>HOW THE MODELS WORK</div><div class='hero-title'>Two models. Different jobs.</div>", unsafe_allow_html=True)
    col1,col2=st.columns(2)
    with col1:
        st.markdown("<div class='panel'><h3>🌲 Random Forest</h3><p>Supervised classification</p><p class='small-muted'>Learns from labelled examples and predicts a traffic category such as Normal, DoS, PortScan or BruteForce.</p></div>",unsafe_allow_html=True)
        st.write("**Output:** predicted traffic label and Normal/Attack grouping.")
    with col2:
        st.markdown("<div class='panel'><h3>🧭 Isolation Forest</h3><p>Unsupervised anomaly detection</p><p class='small-muted'>Looks for records that are unusual compared with the overall feature distribution. It does not learn attack names.</p></div>",unsafe_allow_html=True)
        st.write("**Output:** Normal/Anomaly flag and anomaly score. Higher score means more unusual in this app.")
    metrics_path = BASE_DIR / "models" / "metrics_summary.json"
    if metrics_path.exists():
        metrics=json.loads(metrics_path.read_text())
        st.markdown("### Training evaluation (simulated dataset)")
        st.metric("Random Forest test accuracy", f"{metrics.get('rf_test_accuracy',0)*100:.2f}%")
        st.caption("This metric belongs to the original simulated-data train/test experiment. It is not a live evaluation of an uploaded CSV or evidence of real-world defence performance.")
        if "feature_importance" in metrics:
            imp=pd.Series(metrics["feature_importance"]).sort_values()
            fig,ax=plt.subplots(figsize=(8,4)); imp.plot(kind="barh",ax=ax,color="#39c6ad"); ax.set_title("Random Forest feature importance"); ax.set_xlabel("Importance")
            st.pyplot(fig,use_container_width=True); plt.close(fig)

else:
    st.markdown("<div class='eyebrow'>PROJECT INFORMATION</div><div class='hero-title'>About SENTINEL-X AI</div>", unsafe_allow_html=True)
    st.markdown("""
    <div class='panel'>
    <h3>Project purpose</h3>
    SENTINEL-X AI is an academic defensive cybersecurity prototype. It demonstrates how machine learning can classify labelled network-flow records and flag statistically unusual traffic for further review.
    <h3>Current dataset</h3>
    The ZIP includes a reproducibly generated <b>simulated</b> dataset. It is not genuine defence traffic and is not CICIDS2017/UNSW-NB15.
    <h3>Model boundary</h3>
    Predictions are not proof of an intrusion. Real deployment would require validated public/authorized traffic data, careful testing, monitoring, and human review.
    </div>
    """, unsafe_allow_html=True)
    st.markdown("**Supported upload format:** the 11 numeric flow columns plus `Protocol` (TCP, UDP or ICMP), or equivalent `Proto_ICMP`, `Proto_TCP`, `Proto_UDP` columns. `Label` and `Flow_ID` are optional display fields and are never model inputs.")

st.divider()
st.markdown("<div class='small-muted'>SENTINEL-X AI • Academic demonstration only • Suspicious flags require human verification.</div>", unsafe_allow_html=True)
