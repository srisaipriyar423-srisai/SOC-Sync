import streamlit as st
import time
import threading
from flask import Flask, request, jsonify
from datetime import datetime

# ─────────────────────────────────────────────
# SHARED MEMORY — alerts list lives here
# Both Flask and Streamlit read/write to this
# ─────────────────────────────────────────────
if "alerts" not in st.session_state:
    st.session_state.alerts = []

# ─────────────────────────────────────────────
# THREAT → TRYHACKME + LETSDEFEND MAPPING
# Add more threat types here as you expand
# ─────────────────────────────────────────────
ROOM_MAP = {
    "BruteForce": {
        "tryhackme_room": "Hydra",
        "tryhackme_url": "https://tryhackme.com/room/hydra",
        "tryhackme_why": "Hydra is the tool attackers use for brute force. Knowing how it works lets you detect and block it.",
        "letsdefend_url": "https://app.letsdefend.io/training/lessons/network-log-analysis",
        "letsdefend_label": "Network Log Analysis — LetsDefend"
    },
    "PortScan": {
        "tryhackme_room": "Further Nmap",
        "tryhackme_url": "https://tryhackme.com/room/furthernmap",
        "tryhackme_why": "Port scans are reconnaissance. Learning Nmap teaches you exactly what the attacker sees.",
        "letsdefend_url": "https://app.letsdefend.io/training/lessons/network-log-analysis",
        "letsdefend_label": "Network Log Analysis — LetsDefend"
    },
    "C2_Communication": {
        "tryhackme_room": "TShark Basics",
        "tryhackme_url": "https://tryhackme.com/room/tsharkthebasics",
        "tryhackme_why": "C2 traffic hides in normal-looking packets. TShark teaches you to spot it.",
        "letsdefend_url": "https://app.letsdefend.io/training/lessons/malware-traffic-analysis",
        "letsdefend_label": "Malware Traffic Analysis — LetsDefend"
    }
}

# ─────────────────────────────────────────────
# FLASK WEBHOOK RECEIVER
# Splunk calls POST /alert when it detects a threat
# ─────────────────────────────────────────────
flask_app = Flask(__name__)

@flask_app.route("/alert", methods=["POST"])
def receive_alert():
    data = request.json or {}
    threat = data.get("threat", "BruteForce")
    room_info = ROOM_MAP.get(threat, ROOM_MAP["BruteForce"])

    case = {
        "id":         len(st.session_state.alerts) + 1,
        "time":       datetime.now().strftime("%H:%M:%S"),
        "date":       datetime.now().strftime("%d %b %Y"),
        "threat":     threat,
        "severity":   data.get("severity", "HIGH"),
        "source_ip":  data.get("source_ip", "192.168.1.45"),
        "target":     data.get("target", "DC01"),
        "raw":        data.get("raw", "5 failed login attempts from same IP in 60 seconds"),
        "status":     "OPEN",
        "room":       room_info
    }

    st.session_state.alerts.append(case)
    print(f"[SOC Sync] Case created: {case['threat']} from {case['source_ip']}")
    return jsonify({"status": "case created", "case_id": case["id"]})

# Run Flask in a background thread so Streamlit can run at the same time
def run_flask():
    flask_app.run(port=5000, debug=False, use_reloader=False)

flask_thread = threading.Thread(target=run_flask, daemon=True)
if not flask_thread.is_alive():
    flask_thread.start()

# ─────────────────────────────────────────────
# STREAMLIT DASHBOARD
# Everything below is your UI
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="SOC Sync",
    page_icon="🛡️",
    layout="wide"
)

# Header
st.title("🛡️ SOC Sync")
st.caption("Real-time threat detection → investigation → training pipeline")

# Live indicator
col_status, col_refresh = st.columns([3, 1])
with col_status:
    st.markdown("🟢 **LIVE** — Listening on `localhost:5000/alert`")
with col_refresh:
    if st.button("🔄 Refresh now"):
        st.rerun()

st.divider()

# Metric row — summary numbers at the top
m1, m2, m3, m4 = st.columns(4)
total   = len(st.session_state.alerts)
open_c  = len([a for a in st.session_state.alerts if a["status"] == "OPEN"])
closed  = total - open_c
high    = len([a for a in st.session_state.alerts if a["severity"] == "HIGH"])

m1.metric("Total Cases",   total)
m2.metric("Open",          open_c)
m3.metric("Closed",        closed)
m4.metric("High Severity", high)

st.divider()

# Main case feed
if not st.session_state.alerts:
    st.info("⏳ No alerts yet. Run `python fake_logs.py` in a second terminal to simulate an attack.")
    st.code("python fake_logs.py", language="bash")
else:
    st.subheader(f"Cases — {total} detected")

    # Show newest first
    for case in reversed(st.session_state.alerts):

        # Colour the severity badge
        severity_color = "🔴" if case["severity"] == "HIGH" else "🟠"

        with st.expander(
            f"{severity_color} Case #{case['id']:03d} — {case['threat']}  |  {case['source_ip']}  |  {case['time']}",
            expanded=True
        ):
            left, right = st.columns(2)

            # Left column — incident details
            with left:
                st.markdown("**Incident Details**")
                st.markdown(f"- **Threat type:** `{case['threat']}`")
                st.markdown(f"- **Severity:** `{case['severity']}`")
                st.markdown(f"- **Source IP:** `{case['source_ip']}`")
                st.markdown(f"- **Target:** `{case['target']}`")
                st.markdown(f"- **Detected:** {case['date']} at {case['time']}")
                st.markdown(f"- **Status:** `{case['status']}`")

                st.markdown("**Raw Log Evidence**")
                st.code(case["raw"], language="text")

            # Right column — training and investigation
            with right:
                st.markdown("**🛡️ Investigate — LetsDefend**")
                st.caption(
                    "Use the SOC methodology: collect evidence → "
                    "analyse IOCs → make a decision → close the case"
                )
                st.link_button(
                    f"Open: {case['room']['letsdefend_label']} ↗",
                    case["room"]["letsdefend_url"],
                    use_container_width=True
                )

                st.markdown("**📚 Train — TryHackMe**")
                st.caption(case["room"]["tryhackme_why"])
                st.link_button(
                    f"Start room: {case['room']['tryhackme_room']} ↗",
                    case["room"]["tryhackme_url"],
                    use_container_width=True
                )

                # Close case button
                st.markdown("**Actions**")
                if case["status"] == "OPEN":
                    if st.button(f"✅ Mark Case #{case['id']:03d} as closed", key=f"close_{case['id']}"):
                        case["status"] = "CLOSED"
                        st.rerun()
                else:
                    st.success("Case closed")

# Auto-refresh every 5 seconds
time.sleep(5)
st.rerun()
