import streamlit as st
import pandas as pd
import json
import plotly.express as px
import os

# --- PAGE CONFIG ---
st.set_page_config(page_title="CCTV Network Attack Detection", page_icon="🛡️", layout="wide")

st.title("🛡️ CCTV Network Attack Detection Dashboard")
st.markdown("Monitor, analyze, and understand security threats to your smart surveillance infrastructure.")

# --- DATA LOADING ---
@st.cache_data
def load_data(filepath):
    if os.path.exists(filepath):
        with open(filepath, 'r') as f:
            data = json.load(f)
            return pd.DataFrame(data)
    else:
        return pd.DataFrame()

DATA_DIR = "Json files"

alerts_df = load_data(os.path.join(DATA_DIR, "alerts.json"))
behaviour_df = load_data(os.path.join(DATA_DIR, "behaviour_alerts.json"))
chains_df = load_data(os.path.join(DATA_DIR, "attack_chains.json"))

# Convert time columns to datetime
if not alerts_df.empty:
    alerts_df['start_time'] = pd.to_datetime(alerts_df['start_time'])
    alerts_df['end_time'] = pd.to_datetime(alerts_df['end_time'])

if not behaviour_df.empty:
    behaviour_df['start_time'] = pd.to_datetime(behaviour_df['start_time'])
    behaviour_df['end_time'] = pd.to_datetime(behaviour_df['end_time'])

if not chains_df.empty:
    chains_df['start_time'] = pd.to_datetime(chains_df['start_time'])
    chains_df['end_time'] = pd.to_datetime(chains_df['end_time'])


# --- SIDEBAR FILTERS ---
st.sidebar.header("🔍 Filters")

# Filters based on behaviour_df (as it has more context)
if not behaviour_df.empty:
    selected_severities = st.sidebar.multiselect(
        "Severity",
        options=behaviour_df['severity'].unique().tolist(),
        default=behaviour_df['severity'].unique().tolist()
    )

    selected_protocols = st.sidebar.multiselect(
        "Protocol",
        options=behaviour_df['protocol'].unique().tolist(),
        default=behaviour_df['protocol'].unique().tolist()
    )

    selected_ips = st.sidebar.multiselect(
        "Source IP",
        options=behaviour_df['src_ip'].unique().tolist(),
        default=behaviour_df['src_ip'].unique().tolist()
    )

    # Apply filters
    filtered_df = behaviour_df[
        (behaviour_df['severity'].isin(selected_severities)) &
        (behaviour_df['protocol'].isin(selected_protocols)) &
        (behaviour_df['src_ip'].isin(selected_ips))
    ]

    if not alerts_df.empty:
        filtered_alerts_df = alerts_df[
            (alerts_df['severity'].isin(selected_severities)) &
            (alerts_df['protocol'].isin(selected_protocols)) &
            (alerts_df['src_ip'].isin(selected_ips))
        ]
    else:
        filtered_alerts_df = pd.DataFrame()

else:
    filtered_df = pd.DataFrame()
    filtered_alerts_df = pd.DataFrame()


# --- KEY METRICS ---
st.header("📊 Key Security Metrics")
col1, col2, col3 = st.columns(3)

if not filtered_df.empty:
    # Use alerts_df for total alerts if available, otherwise fallback to behaviour_df
    total_alerts = len(filtered_alerts_df) if not filtered_alerts_df.empty else len(filtered_df)
    critical_threats = len(filtered_df[filtered_df['severity'].isin(['high', 'critical'])])
    avg_confidence = filtered_df['confidence'].mean()

    col1.metric("Total Alerts", total_alerts)
    col2.metric("Critical / High Threats", critical_threats)
    col3.metric("Avg Confidence Score", f"{avg_confidence:.2f}")
else:
    col1.metric("Total Alerts", 0)
    col2.metric("Critical / High Threats", 0)
    col3.metric("Avg Confidence Score", "0.00")

st.divider()

# --- ATTACK TIMELINE ---
st.header("📈 Attack Timeline")
if not filtered_df.empty:
    # Group by start_time (rounded to minute for better visualization if many alerts)
    timeline_df = filtered_df.copy()
    timeline_df['time_grouped'] = timeline_df['start_time'].dt.floor('min')
    timeline_data = timeline_df.groupby('time_grouped').size().reset_index(name='count')
    fig = px.line(timeline_data, x='time_grouped', y='count', markers=True,
                  title="Alerts Over Time (per minute)", labels={'time_grouped': 'Time', 'count': 'Number of Alerts'})
    st.plotly_chart(fig, width='stretch')
else:
    st.info("No data available for the timeline.")

st.divider()

# --- EXPLAINABILITY ---
st.header("🧠 Explainability & MITRE ATT&CK Mapping")
st.markdown("Detailed reasoning and tactical context for each detected alert.")

if not filtered_df.empty:
    for index, row in filtered_df.iterrows():
        with st.expander(f"Alert: {row.get('attack_name', row.get('alert_type', 'Unknown'))} | IP: {row.get('src_ip', 'Unknown')} | Severity: {row.get('severity', 'Unknown').upper()}"):
            st.markdown(f"**Reasoning:** {row.get('reasoning', 'N/A')}")

            c1, c2 = st.columns(2)
            c1.markdown(f"**MITRE ID:** `{row.get('mitre_id', 'N/A')}`")
            c1.markdown(f"**Technique:** {row.get('mitre_technique', 'N/A')}")
            c1.markdown(f"**Category:** {row.get('category', 'N/A')}")

            c2.markdown(f"**Impact:** {row.get('impact', 'N/A')}")
            c2.markdown(f"**Recommended Action:** {row.get('recommended_action', 'N/A')}")
            c2.markdown(f"**Confidence:** {row.get('confidence', 'N/A')}")
else:
    st.info("No explainability data to display based on current filters.")

st.divider()

# --- ATTACK STORIES / CHAINS ---
st.header("🔗 Attack Stories & Chains")
st.markdown("Correlated events forming complex attack chains.")

if not chains_df.empty:
    # Filter chains based on selected IPs if applicable
    if 'selected_ips' in locals() and selected_ips:
        filtered_chains = chains_df[chains_df['src_ip'].isin(selected_ips)]
    else:
        filtered_chains = chains_df

    if not filtered_chains.empty:
        for index, row in filtered_chains.iterrows():
            st.subheader(f"Story for {row.get('src_ip', 'Unknown')} - {row.get('attack_stage', 'Unknown')}")
            st.markdown(f"**Time Window:** {row.get('start_time', 'Unknown')} to {row.get('end_time', 'Unknown')}")
            st.markdown(f"**Protocols Involved:** {', '.join(row.get('involved_protocols', []))}")
            st.markdown(f"**MITRE Techniques:** {', '.join(row.get('mitre_techniques', []))}")
            st.markdown(f"**Summary:** {row.get('reasoning_summary', 'N/A')}")

            st.markdown("**Attack Chain Steps:**")
            chain = row.get('attack_chain', [])
            if isinstance(chain, list):
                for step in chain:
                    st.markdown(f"- {step}")
            else:
                st.markdown(f"- {chain}")
            st.write("---")
    else:
         st.info("No attack chains to display based on current filters.")
else:
    st.info("No attack chains data available.")
