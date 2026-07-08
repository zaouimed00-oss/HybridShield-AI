import streamlit as st
import pandas as pd
import json
import os
import plotly.express as px
import plotly.graph_objects as go
from collections import Counter
from urllib.parse import urlparse

from src.pipeline.hybrid_detector import hybrid_detect
from src.reports.pdf_report import generate_pdf_report
from src.reports.report_generator import load_history as load_history_reports

def get_domain_and_length(raw_url: str):
    """
    - Ajoute https:// si l'URL n'a pas de scheme
    - Retourne (domain, total_length)
    """
    url = raw_url.strip()

    if not url:
        return "", 0, None

    # Ajouter scheme si manketch
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    # netloc = domain (sans port)
    netloc = parsed.netloc or ""
    # sécurité: www. t7iydha ila bghiti
    netloc = netloc.replace("www.", "")

    total_len = len(url)

    return netloc, total_len, url  # rj3na url normalisé aussi

def load_css():
    st.markdown(
        """
    <style>
    /* ==========================
       GLOBAL LAYOUT
    ========================== */


    .stApp {
        background: transparent;
    }

    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
        max-width: 1400px;
    }

    /* Titles */

    h1, h2, h3 {
        color: var(--text-color);
        font-weight: 700;
    }

    /* Text */

    p, li, label, span {
        color: var(--text-color);
    }

    /* Horizontal line */

    hr {
        margin-top: 2rem;
        margin-bottom: 2rem;
        border-color: rgba(128, 128, 128, 0.2);
    }



    /* ==========================
       SIDEBAR
    ========================== */
    section[data-testid="stSidebar"] {
        background: #E5E7EB;
        border-right: 1px solid #CBD5E1;
    }

    section[data-testid="stSidebar"] img {
        padding: 0.5rem;
        background: transparent;
    }

    section[data-testid="stSidebar"] div[data-testid="stMarkdownContainer"] {
        text-align: center;
    }

    section[data-testid="stSidebar"] h2 {
        color: #0F172A;
        font-weight: 800;
        margin-bottom: 0;
    }

    section[data-testid="stSidebar"] p {
        color: #64748B !important;
        text-align: center !important;
        margin-top: 0.3rem;
        font-size: 0.95rem;
    }

    /* Menu */
    div[role="radiogroup"] label {
        background: transparent;
        border-radius: 10px;
        padding: 0.4rem 0.8rem;
        transition: all 0.2s ease;
    }

    div[role="radiogroup"] label:hover {
        background: rgba(24, 210, 255, 0.12);
    }

    /* ==========================
       BUTTONS
    ========================== */
    .stButton > button {
        width: 100%;
        height: 52px;
        border: none;
        border-radius: 12px;
        background: linear-gradient(135deg, #18D2FF, #0EA5E9);
        color: white;
        font-weight: 700;
        font-size: 16px;
        transition: all 0.25s ease;
        box-shadow: 0 4px 14px rgba(14, 165, 233, 0.25);
    }

    .stButton > button:hover {
        transform: translateY(-2px);
        box-shadow: 0 8px 20px rgba(14, 165, 233, 0.35);
    }

    /* ==========================
       INPUTS
    ========================== */
    .stTextInput input {
        border-radius: 12px;
        border: 1px solid #CBD5E1;
        padding: 0.75rem;
    }

    .stTextInput input:focus {
        border-color: #18D2FF;
        box-shadow: 0 0 0 1px #18D2FF;
    }

    /* ==========================
       METRICS
    ========================== */
    div[data-testid="stMetric"] {
        background: linear-gradient(135deg, #0F172A, #1E293B);
        border: 1px solid #334155;
        border-radius: 16px;
        padding: 1rem;
        box-shadow: 0 8px 24px rgba(15, 23, 42, 0.15);
    }

    div[data-testid="stMetric"] label,
    div[data-testid="stMetric"] p,
    div[data-testid="stMetricLabel"] {
        color: #94A3B8 !important;
        font-size: 0.95rem !important;
        font-weight: 600 !important;
    }

    div[data-testid="stMetricValue"] {
        color: #F8FAFC !important;
        font-size: 2rem !important;
        font-weight: 800 !important;
    }

    div[data-testid="stMetricDelta"] {
        color: #18D2FF !important;
    }

    /* ==========================
       TABLES
    ========================== */
    div[data-testid="stDataFrame"] {
        border-radius: 14px;
        overflow: hidden;
        border: 1px solid #E2E8F0;
    }

    /* ==========================
       EXPANDERS
    ========================== */
    .streamlit-expanderHeader {
        font-weight: 700;
        color: #0F172A;
    }

    /* ==========================
       CODE BLOCKS
    ========================== */
    .stCodeBlock {
        border-radius: 12px;
    }

    /* ==========================
       ALERTS
    ========================== */
    div[data-baseweb="notification"] {
        border-radius: 12px;
    }

    /* ==========================
       DOWNLOAD BUTTON
    ========================== */
    .stDownloadButton button {
        border-radius: 12px;
        font-weight: 700;
    }

    /* ==========================
       SCROLLBAR
    ========================== */
    ::-webkit-scrollbar {
        width: 10px;
        height: 10px;
    }

    ::-webkit-scrollbar-track {
        background: #E2E8F0;
    }

    ::-webkit-scrollbar-thumb {
        background: #94A3B8;
        border-radius: 10px;
    }

    ::-webkit-scrollbar-thumb:hover {
        background: #64748B;
    }
    </style>
    """,
        unsafe_allow_html=True,
    )


LOGO_PATH = "assets/logo_2.png"

st.set_page_config(
    page_title="HybridShield AI",
    page_icon="🛡️",
    layout="wide",
)

load_css()

col1, col2 = st.columns([1, 4])

with col1:
    st.image(LOGO_PATH, width=140)

with col2:
    st.markdown(
        """
        <h1 style="
            margin-bottom:0;
            margin-top:15px;
            font-size:56px;
            font-weight:800;
        ">
            HybridShield AI
        </h1>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <p style="
            font-size:22px;
            margin-top:-10px;
        ">
            Multi-Layer Phishing Detection Platform
        </p>
        """,
        unsafe_allow_html=True,
    )

# ==================================
# SESSION STATE
# ==================================

if "result" not in st.session_state:
    st.session_state.result = None

if "pdf_path" not in st.session_state:
    st.session_state.pdf_path = None

# ==================================
# SIDEBAR
# ==================================

with st.sidebar:
    st.image(LOGO_PATH, use_container_width=True)

    st.divider()

    page = st.radio("Menu", ["Scanner", "Statistics", "About"])

# ==================================
# HISTORY LOADER (JSON fallback)
# ==================================


@st.cache_data
def load_history_local():
    """
    Fallback local JSON history reader (if you gardes les JSON).
    Utilisée seulement si load_history_reports() retourne None.
    """
    scan_dir = "reports/scans"
    rows = []

    if os.path.exists(scan_dir):
        for f in os.listdir(scan_dir):
            if f.endswith(".json"):
                try:
                    path = os.path.join(scan_dir, f)
                    with open(path, "r", encoding="utf-8") as fp:
                        data = json.load(fp)

                    timestamp = f.replace("scan_", "").replace(".json", "")

                    rows.append(
                        {
                            "Decision": data.get("decision"),
                            "Risk": data.get("risk_score"),
                            "Confidence": data.get("confidence"),
                            "Trusted": data.get("trusted", False),
                            "Timestamp": timestamp,
                            "File": f,
                        }
                    )
                except Exception:
                    pass

    return pd.DataFrame(rows)


def get_history_df():
    """
    Essaie d'abord d'utiliser report_generator.load_history(),
    sinon revient à la version locale.
    """
    df = load_history_reports(limit=None)
    if df is not None and not df.empty:
        # Adapter les colonnes au format utilisé dans Statistics
        # On suppose que df contient: url, decision, confidence, risk_score, lexical_score, timestamp
        df = df.copy()
        df["Decision"] = df["decision"]
        df["Risk"] = df["risk_score"]
        df["Confidence"] = df["confidence"]
        df["Trusted"] = df.get("trusted", False)
        df["Timestamp"] = df["timestamp"]
        df["File"] = df["url"].fillna("scan")
        df["URL"] = df["url"]
        return df[["Decision", "Risk", "Confidence", "Trusted", "Timestamp", "File", "URL"]]
    # fallback JSON
    return load_history_local()


# ==================================
# SCANNER PAGE
# ==================================

if page == "Scanner":
    st.header("Real-Time URL Threat Analysis")

    st.markdown("""

    Our hybrid engine combines multiple independent security layers:

    - **Lexical Machine Learning**
    - **Domain Heuristics**
    - **Brand Impersonation Detection**
    - **DNS Resolution**
    - **WHOIS / RDAP Analysis**
    - **SSL/TLS Validation**
    - **VirusTotal Threat Intelligence**
    - **Browser Behavior Analysis**
    - **HTML & JavaScript Inspection**
    - **OCR Visual Inspection**
    - **Hybrid Risk Scoring Engine**
    """)

    url = st.text_input("Enter URL", key="url_input",placeholder="https://example.com")

    if st.button("Scan URL"):
        if not url:
            st.warning("Please enter a URL")
        else:
            with st.spinner("Scanning..."):
                result = hybrid_detect(url)

            st.session_state.result = result

            # Génération du PDF avec la nouvelle signature
            pdf_path = generate_pdf_report(
                url,
                result,
                screenshot_path=result.get(
                    "browser",
                    {}
                ).get("screenshot_path")
            )
            st.session_state.pdf_path = pdf_path

            # Clear cache de l'historique
            load_history_local.clear()
            # (load_history_reports utilise sa propre cache interne @st.cache_data si tu l'as mis)

    # =====================
    # DISPLAY RESULT
    # =====================

    if st.session_state.result:
        result = st.session_state.result

        pdf_path = st.session_state.pdf_path

        decision = result["decision"]

        if decision == "SAFE":
            st.success(f"SAFE ({result['confidence']}%)")
        elif decision == "SUSPICIOUS":
            st.warning(f"SUSPICIOUS ({result['confidence']}%)")
        else:
            st.error(f"MALICIOUS ({result['confidence']}%)")

        st.subheader("Risk Score")

        risk = result["risk_score"]
        st.metric("Risk Score", risk)

        if risk < 35:
            st.success("LOW RISK")
        elif risk < 80:
            st.warning("MEDIUM RISK")
        else:
            st.error("HIGH RISK")

        fig = go.Figure(
            go.Indicator(
                mode="gauge+number",
                value=risk,
                number={"font": {"size": 48, "color": "#0F172A"}},
                title={"text": "Risk Score", "font": {"size": 24, "color": "#0F172A"}},
                gauge={
                    "axis": {
                        "range": [0, 100],
                        "tickcolor": "#0F172A",
                        "tickfont": {"color": "#0F172A", "size": 14},
                    },
                    "bar": {"color": "#18D2FF"},
                    "bgcolor": "white",
                    "steps": [
                        {"range": [0, 35], "color": "#22C55E"},
                        {"range": [35, 80], "color": "#F59E0B"},
                        {"range": [80, 100], "color": "#EF4444"},
                    ],
                },
            )
        )

        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            height=350,
            margin=dict(l=20, r=20, t=60, b=20),
        )

        st.plotly_chart(fig, use_container_width=True)

        col1, col2, col3, col4, col5, col6, col7 = st.columns(7)

        with col1:
            st.metric("Decision", result["decision"])

        with col2:
            st.metric("Confidence", f"{result['confidence']}%")

        with col3:
            st.metric("Lexical Score", result["lexical_score"])

        with col4:
            st.metric("Trusted", "YES" if result["trusted"] else "NO")

        with col5:
            st.metric("Indicators", len(result["reasons"]))
        
        with col6:
            st.metric(
                "Scan Time",
                f"{result['processing_time_ms']/1000:.1f}s"
            )

        with col7:
            st.metric(
                "VT Malicious",
                result.get(
                    "virustotal",
                    {}
                ).get(
                    "malicious",
                    0
                )
            )

        st.subheader("URL Information")

        browser = result.get("browser", {})
        st.write("**Original URL:**")
        st.code(url)

        st.write("**Final URL:**")
        st.code(browser.get("final_url", "N/A"))

        st.subheader("Risk Factors")
        for reason in result["reasons"]:
            st.write(f"• {reason}")

        # =====================
        # DNS
        # =====================

        st.subheader("DNS")
        dns = result.get("dns", {})
        col1, col2 = st.columns(2)

        with col1:
            st.metric("DNS Exists", str(dns.get("dns_exists")))

        with col2:
            st.metric("IP Address", dns.get("resolved_ip", "N/A"))

        # =====================
        # WHOIS
        # =====================

        st.subheader("WHOIS / RDAP")
        whois = result.get("whois", {})

        col1, col2, col3 = st.columns(3)

        with col1:
            st.metric(
                "Domain Age (days)",
                str(whois.get("domain_age_days", "N/A")),
            )

        with col2:
            st.metric(
                "Creation Date",
                str(whois.get("creation_date", "N/A")),
            )

        with col3:
            st.metric(
                "WHOIS Available",
                str(whois.get("whois_available", False)),
            )

        domain, total_len, normalized_url = get_domain_and_length(url)
        parsed = urlparse(normalized_url)
        scheme = parsed.scheme or "https"

        col1, col2, col3 = st.columns(3)

        with col1:
            st.metric("Domain", domain)

        with col2:
            st.metric("Scheme", scheme.upper())

        with col3:
            st.metric("URL Length", total_len)

        # =====================
        # SSL
        # =====================

        st.subheader("SSL / TLS")
        ssl_info = result.get("ssl", {})
        col1, col2, col3 = st.columns(3)

        with col1:
            st.metric("SSL Valid", str(ssl_info.get("ssl_valid", False)))

        with col2:
            st.metric("Issuer", str(ssl_info.get("issuer", "N/A")))

        with col3:
            st.metric("Subject", str(ssl_info.get("subject", "N/A")))

        # =====================
        # VIRUSTOTAL
        # =====================
        st.subheader("VirusTotal")

        vt = result.get(
            "virustotal",
            {}
        )

        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric(
                "Malicious",
                vt.get("malicious", 0)
            )

        with col2:
            st.metric(
                "Suspicious",
                vt.get("suspicious", 0)
            )

        with col3:
            st.metric(
                "Harmless",
                vt.get("harmless", 0)
            )

        with col4:
            st.metric(
                "Reputation",
                vt.get("reputation", 0)
            )

        #st.json(vt)

        # =====================
        # DETAILS
        # =====================

        with st.expander("Browser Analysis"):
            st.json(result.get("browser", {}))

        with st.expander("HTML Analysis"):
            st.json(result.get("html", {}))

        with st.expander("OCR Screenshot Analysis"):
            st.json(result.get("screenshot", {}))

        with st.expander("SSL / TLS Details"):
            st.json(result.get("ssl", {}))

        # =====================
        # SCREENSHOT
        # =====================

        screenshot_path = result.get( "browser", {} ).get("screenshot_path")

        if screenshot_path and os.path.exists(screenshot_path):
            st.subheader("Captured Screenshot")
            st.image(screenshot_path, use_container_width=True)

        # =====================
        # PDF
        # =====================

        st.subheader("PDF Report")

        if pdf_path and os.path.exists(pdf_path):
            with open(pdf_path, "rb") as file:
                st.download_button(
                    label="📄 Download PDF Report",
                    data=file,
                    file_name=os.path.basename(pdf_path),
                    mime="application/pdf",
                )

        # =====================
        # RAW JSON
        # =====================

        show_debug = st.checkbox("Show Raw JSON (Debug)", key="show_debug")

        if show_debug:
            st.json(result)

# ==================================
# STATISTICS PAGE
# ==================================

elif page == "Statistics":
    st.title("📊 Statistics")

    df_history = get_history_df()

    if df_history.empty:
        st.info("No scans available.")
    else:
        total_scans = len(df_history)

        malicious_count = len(
            df_history[df_history["Decision"] == "MALICIOUS"]
        )

        suspicious_count = len(
            df_history[df_history["Decision"] == "SUSPICIOUS"]
        )

        safe_count = len(
            df_history[df_history["Decision"] == "SAFE"]
        )

        avg_risk = round(
            df_history["Risk"].mean(),
            1
        )

        malicious_rate = round(
            malicious_count
            / total_scans
            * 100,
            1
        )

        avg_scan_time = 0

        try:
            scan_times = []

            scans_dir = "reports/scans"

            for file in os.listdir(scans_dir):

                if file.endswith(".json"):

                    with open(
                        os.path.join(scans_dir, file),
                        "r",
                        encoding="utf-8"
                    ) as f:

                        data = json.load(f)

                        if "processing_time_ms" in data:

                            scan_times.append(
                                data["processing_time_ms"]
                            )

            if scan_times:

                avg_scan_time = round(
                    sum(scan_times)
                    / len(scan_times)
                    / 1000,
                    2
                )

        except:
            pass
        col1, col2, col3, col4, col5, col6, col7 = st.columns(7)

        with col1:
            st.metric(
                "Total Scans",
                total_scans
            )

        with col2:
            st.metric(
                "Malicious",
                malicious_count
            )

        with col3:
            st.metric(
                "Suspicious",
                suspicious_count
            )

        with col4:
            st.metric(
                "Safe",
                safe_count
            )

        with col5:
            st.metric(
                "Average Risk",
                f"{avg_risk}/100"
            )

        with col6:
            st.metric(
                "Avg Scan Time",
                f"{avg_scan_time}s"
            )

        with col7:
            st.metric(
                "Threat Rate",
                f"{malicious_rate}%"
            )

        st.divider()

        most_common = (
            df_history["Decision"]
            .value_counts()
            .idxmax()
        )

        st.info(
            f"Most Common Decision: {most_common}"
        )

        search = st.text_input("Search scans")

        filter_decision = st.selectbox(
            "Filter", ["ALL", "SAFE", "SUSPICIOUS", "MALICIOUS"]
        )

        df_filtered = df_history.copy()

        if search:
            df_filtered = df_filtered[
                df_filtered["File"].str.contains(search, case=False, na=False)
            ]

        if filter_decision != "ALL":
            df_filtered = df_filtered[df_filtered["Decision"] == filter_decision]

        st.dataframe(df_filtered, use_container_width=True)

        # Timestamps
        try:
            df_filtered["Timestamp"] = pd.to_datetime(
                df_filtered["Timestamp"], format="%Y%m%d_%H%M%S", errors="coerce"
            )
            timeline = (
                df_filtered.set_index("Timestamp")
                .resample("D")
                .size()
                .reset_index(name="Scans")
            )

            fig3 = px.line(timeline, x="Timestamp", y="Scans", title="Scans Over Time")

            st.plotly_chart(fig3, use_container_width=True)
        except Exception:
            pass

        csv = df_filtered.to_csv(index=False).encode("utf-8")

        st.download_button(
            label="⬇️ Download CSV",
            data=csv,
            file_name="scan_history.csv",
            mime="text/csv",
        )

        # ==========================
        # TOP SCANNED DOMAINS
        # ==========================

        domains = []

        for url in df_filtered["URL"].dropna():

            try:

                if not str(url).strip():
                    continue

                domain = (
                    urlparse(str(url))
                    .netloc
                    .replace("www.", "")
                    .strip()
                )

                if domain:
                    domains.append(domain)

            except Exception:
                pass

        if domains:

            counter = pd.Series(domains).value_counts()

            top_domains = (
                counter
                .head(10)
                .reset_index()
            )

            top_domains.columns = [
                "Domain",
                "Scans"
            ]

            st.subheader(
                "🌐 Top Scanned Domains"
            )

            fig_domains = px.bar(
                top_domains,
                x="Domain",
                y="Scans",
                text="Scans",
                title="Top 10 Most Scanned Domains"
            )

            fig_domains.update_traces(
                textposition="outside",
                textfont_size=14
            )

            fig_domains.update_layout(
                xaxis_title="Domain",
                yaxis_title="Scans",
                uniformtext_minsize=10,
                uniformtext_mode="hide"
            )

            st.plotly_chart(
                fig_domains,
                use_container_width=True
            )

        # ==========================
        # MOST DANGEROUS DOMAINS
        # ==========================

        risk_domains = []

        for _, row in df_filtered.iterrows():

            try:

                url = row["URL"]

                if not str(url).strip():
                    continue

                domain = (
                    urlparse(str(url))
                    .netloc
                    .replace("www.", "")
                    .strip()
                )

                if domain:

                    risk_domains.append(
                        {
                            "Domain": domain,
                            "Risk": row["Risk"]
                        }
                    )

            except Exception:
                pass

        if risk_domains:

            risk_df = pd.DataFrame(
                risk_domains
            )

            danger_df = (
                risk_df
                .groupby("Domain")["Risk"]
                .mean()
                .reset_index()
                .sort_values(
                    by="Risk",
                    ascending=False
                )
                .head(10)
            )

            st.subheader(
                "⚠️ Most Dangerous Domains"
            )

            fig_danger = px.bar(
                danger_df,
                x="Domain",
                y="Risk",
                text="Risk",
                title="Average Risk Score per Domain"
            )

            fig_danger.update_traces(
                texttemplate="%{y:.0f}",
                textposition="outside",
                textfont_size=14
            )

            fig_danger.update_layout(
                xaxis_title="Domain",
                yaxis_title="Average Risk",
                uniformtext_minsize=10,
                uniformtext_mode="hide"
            )

            st.plotly_chart(
                fig_danger,
                use_container_width=True
            )

        st.subheader(
            "Threat Intelligence"
        )

        intel_rows = []

        for _, row in df_filtered.iterrows():

            try:

                domain = (
                    urlparse(
                        row["URL"]
                    ).netloc
                    .replace("www.", "")
                )

                intel_rows.append(
                    {
                        "Domain": domain,
                        "Decision": row["Decision"],
                        "Risk": row["Risk"],
                        "Confidence": row["Confidence"],
                        "Timestamp": row["Timestamp"]
                    }
                )

            except:
                pass

        intel_df = pd.DataFrame(
            intel_rows
        )

        st.dataframe(
            intel_df.sort_values(
                "Risk",
                ascending=False
            ),
            width="stretch"
        )

        st.subheader("Scan Distribution")

        fig = px.pie(
            df_filtered,
            names="Decision",
            title="Decision Distribution",
        )
        st.plotly_chart(fig, use_container_width=True)

        st.subheader("Risk Score Distribution")

        fig2 = px.histogram(df_filtered, x="Risk", nbins=20)
        st.plotly_chart(fig2, use_container_width=True)

# ==================================
# ABOUT PAGE
# ==================================

elif page == "About":
    st.title("ℹ️ About HybridShield AI")

    st.write(
        """
        This project combines multiple phishing detection techniques:

        - 🤖 Lexical Machine Learning Classifier
        - 🌐 Domain & URL Heuristic Analysis
        - 🛡️ Brand Impersonation Detection
        - 🌍 DNS Resolution Analysis
        - 📄 WHOIS / RDAP Domain Analysis
        - 🔒 SSL/TLS Certificate Validation
        - 🦠 VirusTotal Reputation Analysis
        - 🌐 Browser Behavioral Analysis
        - 🧩 HTML & JavaScript Static Analysis
        - 👁️ OCR Screenshot & Visual Phishing Detection
        - 📊 Hybrid Risk Scoring & Confidence Engine

        Developed as a hybrid phishing detection system for SFE 2026.
        """
    )

st.markdown("---")

st.markdown(
    """
    <div style='text-align:center;color:gray;'>
    HybridShield AI © 2026<br/>
    Multi-Layer Phishing Detection Platform<br/>
    Mustapha HAFIDI , Mohamed ZAOUI, and Yassine Sadqi
    </div>
    """,
    unsafe_allow_html=True,
)