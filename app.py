import streamlit as st
import pandas as pd
import joblib

from modules.ids_predict import predict_with_confidence
from modules.osint_integration import run_osint_harvester, load_osint_results
from modules.firewall_manager import is_whitelisted, generate_firewall_command

# ----------------------------
# Load encoder
# ----------------------------
label_encoder = joblib.load("models/label_encoder.pkl")

# ----------------------------
# Page Config
# ----------------------------
st.set_page_config(
    page_title="AURA IDS",
    layout="wide"
)

# ----------------------------
# Cache OSINT results
# ----------------------------
@st.cache_data
def cached_load_results():
    return load_osint_results()

# ----------------------------
# Global Styling
# ----------------------------
st.markdown(
    """
    <style>
    .stApp > header {display: none;}
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header {visibility: hidden;}

    .block-container {
        padding-top: 1rem !important;
        padding-bottom: 1rem !important;
    }

    .aura-header {
        background: linear-gradient(135deg, #0F0F1A 0%, #1A1A2E 50%, #16213E 100%);
        padding: 1.2rem 2rem;
        border-radius: 12px;
        margin-bottom: 1.2rem;
        display: flex;
        justify-content: center;
        gap: 1rem;
        border: 1px solid rgba(233, 69, 96, 0.25);
    }

    .aura-logo {
        font-size: 2.5rem;
        font-weight: 900;
        color: #E94560;
    }
    </style>

    <div class="aura-header">
        <div class="aura-logo">AURA</div>
    </div>
    """,
    unsafe_allow_html=True
)

# ----------------------------
# Tabs
# ----------------------------
tab_predict, tab_demo, tab_osint = st.tabs([
    "🛡️ Threat Prediction",
    "🧪 Demo Validation",
    "🌐 Live OSINT Search"
])

# =====================================================
# 🛡️ THREAT PREDICTION
# =====================================================
with tab_predict:

    if 'blocked_ips' not in st.session_state:
        st.session_state.blocked_ips = {}
    if 'suspicious_ips' not in st.session_state:
        st.session_state.suspicious_ips = {}

    st.markdown("### Choose Input Method")
    method = st.radio("Input Source", ["Upload Offline CSV", "Listen to Live Network"], horizontal=True, label_visibility="collapsed")

    df = None
    run_detection = False

    if method == "Upload Offline CSV":
        col1, col2 = st.columns([2, 1])
        with col1:
            uploaded_file = st.file_uploader("Upload CSV file", type=["csv"])
        with col2:
            st.markdown("<br>", unsafe_allow_html=True)
            if st.button("Run Detection", use_container_width=True):
                if uploaded_file is not None:
                    run_detection = True

        if uploaded_file is not None:
            df = pd.read_csv(uploaded_file)
            st.markdown("#### Data Preview")
            st.dataframe(df.head(), use_container_width=True)

    else:
        col1, col2, col3 = st.columns(3)
        with col1:
            interface = st.text_input("Network Interface", "Wi-Fi")
        with col2:
            duration = st.number_input("Duration (seconds)", 10, 300, 30)
        with col3:
            st.markdown("<br>", unsafe_allow_html=True)
            start_capture = st.button("🔥 Start Live Capture", use_container_width=True)

        if start_capture:
            import subprocess
            import sys
            import os
            
            with st.spinner(f"Sniffing packets on '{interface}' for {duration} seconds..."):
                os.makedirs("outputs", exist_ok=True)
                out_csv = "outputs/live_traffic.csv"
                
                cmd = [sys.executable, "realtime_capture.py", "-i", interface, "-d", str(duration), "-o", out_csv]
                
                try:
                    process = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 30)
                    if process.returncode == 0 and os.path.exists(out_csv):
                        st.success("Live Capture Complete!")
                        df = pd.read_csv(out_csv)
                        run_detection = True
                    else:
                        st.error("Capture Failed or No Data Found.")
                        with st.expander("Show Console Output"):
                            st.code(process.stdout + "\n" + process.stderr)
                except Exception as e:
                    st.error(f"Failed to run realtime capture: {e}")

    if run_detection and df is not None:
        try:
            # Add mock IP if predicting on datasets without it (for backward compatibility of existing datasets)
            if "Source IP" not in df.columns:
                import random
                # Generate random external IPs (avoiding 192.168, 10., or 8.8.8.8 which are whitelisted)
                df["Source IP"] = [f"203.0.113.{random.randint(10, 250)}" if random.random() > 0.3 else f"198.51.100.{random.randint(1, 200)}" for _ in range(len(df))]

            labels, confidence = predict_with_confidence(df)

            df['Prediction'] = labels
            df['Confidence'] = confidence
            
            # --- NEW IPS LOGIC ---
            for idx, row in df.iterrows():
                ip = row.get("Source IP", "Unknown")
                pred = row['Prediction']
                conf = row['Confidence'] * 100 if row['Confidence'] <= 1.0 else row['Confidence']

                if pred != "BENIGN" and ip != "Unknown":
                    if is_whitelisted(ip):
                        continue
                    
                    if conf >= 90.0:
                        if ip not in st.session_state.blocked_ips:
                            st.session_state.blocked_ips[ip] = generate_firewall_command(ip)
                            if ip in st.session_state.suspicious_ips:
                                del st.session_state.suspicious_ips[ip]
                    elif conf >= 70.0:
                        if ip not in st.session_state.blocked_ips and ip not in st.session_state.suspicious_ips:
                            st.session_state.suspicious_ips[ip] = {"confidence": round(conf, 2), "prediction": pred}
            # ---------------------

            important_features = [
                "Source IP", "Destination Port", "Flow Duration",
                "Total Length of Fwd Packets", "Total Length of Bwd Packets",
                "Fwd Packet Length Mean", "Bwd Packet Length Mean",
                "Flow Bytes/s", "Flow Packets/s",
                "Init_Win_bytes_forward", "Init_Win_bytes_backward"
            ]

            cols = [c for c in important_features if c in df.columns]
            final_df = df[cols + ["Prediction", "Confidence"]]
            final_df = final_df.sort_values(by="Confidence", ascending=False)

            st.markdown("#### Prediction Results")
            st.dataframe(final_df, use_container_width=True)

            import os
            os.makedirs("outputs", exist_ok=True)
            final_df.to_csv("outputs/predictions.csv", index=False)
            st.success("Predictions saved successfully. See Active Prevention Status below.")

        except Exception as e:
            st.error(f"Error: {e}")

    # Display IPS Status Panels below predictions
    st.markdown("---")
    st.markdown("### 🛡️ Active Prevention Status")
    
    col_block, col_susp = st.columns(2)
    
    with col_block:
        st.error(f"🚨 Actively Blocked IPs ({len(st.session_state.blocked_ips)})")
        if st.session_state.blocked_ips:
            for ip, cmd in st.session_state.blocked_ips.items():
                st.markdown(f"**{ip}**")
                st.code(cmd, language="bash")
        else:
            st.info("No active blocks.")

    with col_susp:
        st.warning(f"⚠️ Suspicious IPs Pending Review ({len(st.session_state.suspicious_ips)})")
        if st.session_state.suspicious_ips:
            for ip, info in list(st.session_state.suspicious_ips.items()):
                col_info, col_btn = st.columns([3, 1])
                with col_info:
                    st.markdown(f"**{ip}** - {info['prediction']} ({info['confidence']}%)")
                with col_btn:
                    if st.button("Block IP", key=f"block_{ip}"):
                        st.session_state.blocked_ips[ip] = generate_firewall_command(ip)
                        del st.session_state.suspicious_ips[ip]
                        if hasattr(st, "rerun"):
                            st.rerun()
                        else:
                            st.experimental_rerun()
        else:
            st.info("No suspicious traffic detected.")

# =====================================================
# 🧪 DEMO MODE
# =====================================================
with tab_demo:

    st.markdown("### Demo Evaluation")

    col1, col2 = st.columns(2)

    with col1:
        sample_size = st.number_input("Sample Size", 10, 1000, 100, 10)

    with col2:
        run_demo = st.button("Run Demo", use_container_width=True)

    if run_demo:
        try:
            df = pd.read_csv("data/unseen_test_data.csv").sample(sample_size, random_state=42)

            y_true = df["Label"]
            X = df.drop("Label", axis=1)

            labels, confidence = predict_with_confidence(X)
            actual_labels = label_encoder.inverse_transform(y_true)

            df["Actual"] = actual_labels
            df["Predicted"] = labels
            df["Confidence"] = confidence
            df["Match"] = df["Actual"] == df["Predicted"]

            accuracy = (df["Match"].sum() / len(df)) * 100

            st.markdown("#### Evaluation Results")
            st.dataframe(df.head(50), use_container_width=True)

            col1, col2 = st.columns(2)
            col1.metric("Accuracy", f"{accuracy:.2f}%")
            col2.metric("Samples", len(df))

        except Exception as e:
            st.error(f"Error: {e}")

# =====================================================
# 🌐 OSINT MODE
# =====================================================
with tab_osint:

    st.markdown("### Live OSINT Threat Intelligence")

    col1, col2 = st.columns([2, 1])

    with col1:
        keyword = st.text_input("Keyword", "")
        severity = st.selectbox("Severity", ["ANY", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
        live = st.checkbox("Live Feeds", True)
        poc = st.checkbox("GitHub PoCs", True)
        correlate = st.checkbox("Correlation", True)

    with col2:
        st.markdown("<br><br>", unsafe_allow_html=True)
        run_osint_btn = st.button("Start OSINT Harvester", use_container_width=True)

    results = None

    if run_osint_btn:
        with st.spinner("Fetching OSINT data..."):
            success, output = run_osint_harvester(
                keyword=keyword.strip(),
                severity=severity,
                live=live,
                poc=poc,
                correlate=correlate
            )

            if success:
                st.success("OSINT completed")
                results = load_osint_results()
            else:
                st.error("Error running OSINT")
                st.code(output)

    if results is None:
        results = cached_load_results()

    # ----------------------------
    # Display Results
    # ----------------------------
    if results:
        st.markdown("---")
        st.markdown("### 📊 Results")

        # 📈 Metrics
        col1, col2, col3 = st.columns(3)
        col1.metric("CVEs", len(results.get("cves", [])) if isinstance(results.get("cves"), pd.DataFrame) else 0)
        col2.metric("Reddit", len(results.get("reddit", [])))
        col3.metric("Correlated", len(results.get("correlated", [])))

        # 🛡️ CVEs
        if isinstance(results.get("cves"), pd.DataFrame) and not results["cves"].empty:
            with st.expander("🛡️ CVEs", True):
                st.dataframe(results["cves"], use_container_width=True)

        # 🗣️ Reddit
        if results.get("reddit"):
            with st.expander("🗣️ Reddit Intel", True):
                try:
                    reddit_df = pd.DataFrame(results["reddit"])
                    st.dataframe(reddit_df, use_container_width=True)
                except:
                    st.warning("Error displaying Reddit data")

        # 🔗 Correlated
        if results.get("correlated"):
            with st.expander("🔗 Correlated Data"):
                st.json(results["correlated"])