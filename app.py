import os
import streamlit as st
import pandas as pd
from dotenv import load_dotenv
from pathlib import Path
from data_generator import generate_dataset
from detector import run_all_detectors
from explainer import explain_anomaly

load_dotenv(dotenv_path=Path(__file__).parent / ".env")

# ── Page config ──────────────────────────────────────────
st.set_page_config(
    page_title="Auth Anomaly Detector",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 Auth Log Anomaly Detector")
st.write("Synthetic login event analysis powered by AI")

# ── Cached data generation ───────────────────────────────
# @st.cache_data means this only runs once
# Streamlit remembers the result until you click "Regenerate"
@st.cache_data
def load_data():
    df = generate_dataset(n_users=10, n_days=7)
    flags = run_all_detectors(df)
    return df, flags

# ── Sidebar controls ─────────────────────────────────────
with st.sidebar:
    st.header("Controls")
    if st.button("🔄 Regenerate Data"):
        # Clear cache so new data is generated
        st.cache_data.clear()
        st.rerun()

    st.divider()
    st.header("Filter by Attack Type")
    show_brute = st.checkbox("Brute Force", value=True)
    show_stuffing = st.checkbox("Credential Stuffing", value=True)
    show_travel = st.checkbox("Impossible Travel", value=True)

# ── Load data ─────────────────────────────────────────────
df, flags = load_data()

# Apply sidebar filters
selected_types = []
if show_brute:
    selected_types.append("Brute Force")
if show_stuffing:
    selected_types.append("Credential Stuffing")
if show_travel:
    selected_types.append("Impossible Travel")

filtered_flags = flags[flags["attack_type"].isin(selected_types)]

# ── Summary cards ─────────────────────────────────────────
st.subheader("Summary")
col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Login Events", len(df))
col2.metric("Anomalies Detected", len(filtered_flags))
col3.metric(
    "Brute Force",
    len(flags[flags["attack_type"] == "Brute Force"])
)
col4.metric(
    "Impossible Travel",
    len(flags[flags["attack_type"] == "Impossible Travel"])
)

st.divider()

# ── Charts ────────────────────────────────────────────────
st.subheader("Attack Breakdown")

chart_col1, chart_col2 = st.columns(2)

with chart_col1:
    # Attack type distribution
    attack_counts = flags["attack_type"].value_counts().reset_index()
    attack_counts.columns = ["Attack Type", "Count"]
    st.bar_chart(attack_counts.set_index("Attack Type"))

with chart_col2:
    # Events over time
    df["date"] = pd.to_datetime(df["timestamp"]).dt.date
    events_by_day = df.groupby("date").size().reset_index(name="Events")
    st.line_chart(events_by_day.set_index("date"))

st.divider()

# ── Anomaly table with Claude analysis ───────────────────
st.subheader(f"Detected Anomalies ({len(filtered_flags)})")

if filtered_flags.empty:
    st.info("No anomalies match the current filters.")
else:
    for i, row in filtered_flags.iterrows():
        # Color code by attack type
        if row["attack_type"] == "Brute Force":
            icon = "🔴"
        elif row["attack_type"] == "Credential Stuffing":
            icon = "🟠"
        else:
            icon = "🟡"

        # Each anomaly is a collapsible expander
        with st.expander(
            f"{icon} {row['attack_type']} — {row['user']} — {row['city']} — {str(row['timestamp'])[:16]}"
        ):
            # Show raw details
            detail_col, analysis_col = st.columns([1, 2])

            with detail_col:
                st.markdown("**Event Details**")
                st.write(f"**Attack:** {row['attack_type']}")
                st.write(f"**User:** {row['user']}")
                st.write(f"**IP:** {row['ip']}")
                st.write(f"**Location:** {row['city']}")
                st.write(f"**Time:** {str(row['timestamp'])[:19]}")
                st.write(f"**Detail:** {row['detail']}")

            with analysis_col:
                st.markdown("**Claude's Analysis**")

                # Only call Claude when user opens this expander
                # This saves API credits — don't analyse everything upfront
                if st.button("Get AI Analysis", key=f"btn_{i}"):
                    with st.spinner("Analysing..."):
                        explanation = explain_anomaly(row.to_dict())
                        # Store in session state so it persists
                        st.session_state[f"explanation_{i}"] = explanation

                # Show explanation if it exists in session state
                if f"explanation_{i}" in st.session_state:
                    st.markdown(st.session_state[f"explanation_{i}"])
                else:
                    st.caption("Click 'Get AI Analysis' to get Claude's assessment of this anomaly.")

st.divider()

# ── Raw data table ────────────────────────────────────────
with st.expander("View Raw Login Events"):
    st.dataframe(
        df[["timestamp", "user", "ip", "city", "country", "success", "anomaly_type"]],
        use_container_width=True
    )