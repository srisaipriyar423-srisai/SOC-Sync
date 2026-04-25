import streamlit as st
import time
import threading
import requests
from flask import Flask, request, jsonify
from datetime import datetime


# ============================================================
# THREAT TO TRAINING MAPPING
# This dictionary maps each threat type to its matching
# TryHackMe room and LetsDefend scenario.
# Add new threat types here to expand the system.
# ============================================================
THREAT_TRAINING_MAP = {
    "BruteForce": {
        "severity_default": "HIGH",
        "description": "Multiple failed login attempts from the same IP address detected, indicating an automated credential attack.",
        "tryhackme_room": "Hydra",
        "tryhackme_url": "https://tryhackme.com/room/hydra",
        "tryhackme_why": "Hydra is the tool attackers use to automate brute force attacks. Completing this room teaches you how it works, what log patterns it creates, and how to detect and block it effectively.",
        "tryhackme_time": "45 minutes",
        "letsdefend_label": "Network Log Analysis",
        "letsdefend_url": "https://app.letsdefend.io/training/lessons/network-log-analysis",
        "letsdefend_desc": "Practice identifying brute force patterns in authentication logs, determining true vs false positives, and writing a structured incident report.",
        "raw_template": "EventCode=4625 — Failed logon for {username} from {ip} on {target}. Logon Type: 3. Failure Reason: Unknown username or bad password.",
    },
    "PortScan": {
        "severity_default": "MEDIUM",
        "description": "Rapid sequential connection attempts across multiple ports detected from a single source, indicating reconnaissance activity.",
        "tryhackme_room": "Further Nmap",
        "tryhackme_url": "https://tryhackme.com/room/furthernmap",
        "tryhackme_why": "Port scans are the first stage of almost every attack. Learning Nmap teaches you what the attacker sees and how to spot the unique signature of an active scan in network logs.",
        "tryhackme_time": "60 minutes",
        "letsdefend_label": "Network Log Analysis",
        "letsdefend_url": "https://app.letsdefend.io/training/lessons/network-log-analysis",
        "letsdefend_desc": "Identify port scan signatures in firewall and network logs, determine whether the scan was automated or targeted, and assess the level of risk.",
        "raw_template": "EventCode=5157 — Windows Filtering Platform blocked connection from {ip} to {target}. 45 unique ports contacted within 30 seconds.",
    },
    "C2_Communication": {
        "severity_default": "CRITICAL",
        "description": "Outbound connection to known command and control infrastructure detected, indicating possible active malware infection.",
        "tryhackme_room": "TShark The Basics",
        "tryhackme_url": "https://tryhackme.com/room/tsharkthebasics",
        "tryhackme_why": "C2 traffic hides inside normal-looking network connections. TShark teaches packet-level inspection, the only reliable way to identify C2 beacons and callbacks in real network traffic.",
        "tryhackme_time": "90 minutes",
        "letsdefend_label": "Malware Traffic Analysis",
        "letsdefend_url": "https://app.letsdefend.io/training/lessons/malware-traffic-analysis",
        "letsdefend_desc": "Analyse PCAP files to identify C2 communication patterns, unusual beacon intervals, and encrypted command channels being used by malware.",
        "raw_template": "EventCode=5156 — Outbound network connection permitted to suspicious IP from {target}. Direction: Outbound. Destination port: 4444.",
    },
    "DataExfiltration": {
        "severity_default": "CRITICAL",
        "description": "Unusually large volume of data transferred from an internal host to an external destination, suggesting data theft in progress.",
        "tryhackme_room": "Snort",
        "tryhackme_url": "https://tryhackme.com/room/snort",
        "tryhackme_why": "Detecting data exfiltration requires understanding network intrusion detection rules. Snort teaches you how to write signatures that catch large or unusual outbound transfers before they complete.",
        "tryhackme_time": "120 minutes",
        "letsdefend_label": "Data Exfiltration Investigation",
        "letsdefend_url": "https://app.letsdefend.io/training/lessons/network-log-analysis",
        "letsdefend_desc": "Investigate unusually large DNS queries, HTTP POST requests, and cloud storage uploads that may indicate sensitive data being exfiltrated from the organisation.",
        "raw_template": "EventCode=4663 — Object access audit. {ip} accessed 450 files on {target} within 10 minutes. Access mask: ReadData.",
    },
    "PhishingURL": {
        "severity_default": "HIGH",
        "description": "User clicked a URL identified as a phishing link. Credential harvesting page or malware download may have been presented.",
        "tryhackme_room": "Phishing Emails",
        "tryhackme_url": "https://tryhackme.com/room/phishingemails1",
        "tryhackme_why": "Phishing is the entry point for most breaches. This room teaches how phishing emails are built, what indicators appear in headers and links, and how to triage employee-reported suspicious emails at scale.",
        "tryhackme_time": "60 minutes",
        "letsdefend_label": "Phishing Email Analysis",
        "letsdefend_url": "https://app.letsdefend.io/training/lessons/phishing-email-analysis",
        "letsdefend_desc": "Analyse email headers, inspect embedded URLs, check domain reputation scores, and write a verdict on whether the reported email was a genuine phishing attempt.",
        "raw_template": "EventCode=4663 — Suspicious URL access detected from {target}. User accessed flagged domain. Source host: {ip}.",
    },
    "PrivilegeEscalation": {
        "severity_default": "CRITICAL",
        "description": "A standard user account has been added to a privileged group or has executed a process with elevated permissions unexpectedly.",
        "tryhackme_room": "Common Linux Privesc",
        "tryhackme_url": "https://tryhackme.com/room/commonlinuxprivesc",
        "tryhackme_why": "Understanding privilege escalation from the attacker side is essential for defending against it. This room covers SUID bits, sudo misconfigurations, and path injection — the techniques that generate the Windows Event IDs Splunk flags.",
        "tryhackme_time": "90 minutes",
        "letsdefend_label": "Endpoint Security Monitoring",
        "letsdefend_url": "https://app.letsdefend.io/training/lessons/endpoint-security",
        "letsdefend_desc": "Use endpoint event logs to identify accounts added to administrator groups, unusual privileged process spawning, and suspicious registry key modification attempts.",
        "raw_template": "EventCode=4728 — A member was added to a security-enabled global group. Account: {username}. Target Group: Domain Admins. Workstation: {target}.",
    },
    "RansomwareIndicator": {
        "severity_default": "CRITICAL",
        "description": "Rapid file system modifications, shadow copy deletion, or file extension renaming detected — indicators consistent with ransomware pre-encryption activity.",
        "tryhackme_room": "Ransomware Tradecraft",
        "tryhackme_url": "https://tryhackme.com/room/androidmalware",
        "tryhackme_why": "Recognising early indicators of ransomware — rapid file changes, shadow copy deletion, encryption activity — before the payload fully deploys can save the entire network. This room explains the full attack chain.",
        "tryhackme_time": "75 minutes",
        "letsdefend_label": "Ransomware Incident Response",
        "letsdefend_url": "https://app.letsdefend.io/training/lessons/ransomware",
        "letsdefend_desc": "Work through a simulated ransomware incident from initial detection through full containment, with emphasis on preserving forensic evidence and preventing lateral spread across the network.",
        "raw_template": "EventCode=4663 — Mass file modification detected on {target}. 847 files renamed in 2 minutes. VSS shadow copies deleted. vssadmin spawned from user context {ip}.",
    },
}


# ============================================================
# INITIALISE SESSION STATE
# Streamlit reruns the script on every interaction.
# st.session_state persists data between reruns.
# ============================================================
if "alerts" not in st.session_state:
    st.session_state.alerts = []

if "flask_started" not in st.session_state:
    st.session_state.flask_started = False

if "active_filter" not in st.session_state:
    st.session_state.active_filter = "All Cases"

if "current_page" not in st.session_state:
    st.session_state.current_page = "Dashboard"

if "trained_threats" not in st.session_state:
    st.session_state.trained_threats = []

if "settings" not in st.session_state:
    st.session_state.settings = {
        "webhook_port": 5000,
        "refresh_interval": 5,
        "analyst_name": "",
        "student_id": "",
        "institution": "",
    }


# ============================================================
# FLASK WEBHOOK RECEIVER
# This runs in a background thread, always listening.
# When Splunk fires its alert it calls POST /alert and
# Flask creates a case and adds it to the shared alerts list.
# ============================================================
flask_app = Flask(__name__)

@flask_app.route("/alert", methods=["POST"])
def receive_alert():
    data = request.json or {}
    threat = data.get("threat", "BruteForce")
    
    # Get training info for this threat type
    training = THREAT_TRAINING_MAP.get(threat, THREAT_TRAINING_MAP["BruteForce"])
    
    source_ip = data.get("source_ip", "192.168.1.45")
    target = data.get("target", "DC01")
    
    # Build the complete case object
    case = {
        "id": len(st.session_state.alerts) + 1,
        "time": datetime.now().strftime("%H:%M:%S"),
        "date": datetime.now().strftime("%d %b %Y"),
        "datetime_full": datetime.now().strftime("%d %b %Y at %H:%M:%S"),
        "threat": threat,
        "severity": data.get("severity", training["severity_default"]),
        "source_ip": source_ip,
        "target": target,
        "status": "OPEN",
        "description": training["description"],
        "raw": data.get("raw", training["raw_template"].format(ip=source_ip, target=target)),
        "training": training,
        "analyst_notes": "",
    }
    
    st.session_state.alerts.append(case)
    print(f"[SOC Sync] New case #{case['id']} — {threat} from {source_ip}")
    return jsonify({"status": "case created", "case_id": case["id"]})


@flask_app.route("/health", methods=["GET"])
def health_check():
    return jsonify({"status": "running", "cases": len(st.session_state.alerts)})


def start_flask():
    """Start Flask in a background daemon thread."""
    if not st.session_state.flask_started:
        flask_thread = threading.Thread(
            target=lambda: flask_app.run(
                port=st.session_state.settings["webhook_port"],
                debug=False,
                use_reloader=False
            ),
            daemon=True
        )
        flask_thread.start()
        st.session_state.flask_started = True

start_flask()


# ============================================================
# HELPER FUNCTIONS
# ============================================================
def get_severity_colour(severity):
    colours = {
        "CRITICAL": "#f85149",
        "HIGH": "#d29922",
        "MEDIUM": "#e3b341",
        "LOW": "#3fb950",
    }
    return colours.get(severity, "#8b949e")


def get_severity_emoji(severity):
    emojis = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢",
    }
    return emojis.get(severity, "⚪")


def simulate_attack(threat_type="BruteForce"):
    """Send a test alert directly to Flask without needing Splunk."""
    training = THREAT_TRAINING_MAP.get(threat_type, THREAT_TRAINING_MAP["BruteForce"])
    try:
        requests.post(
            f"http://localhost:{st.session_state.settings['webhook_port']}/alert",
            json={
                "threat": threat_type,
                "severity": training["severity_default"],
                "source_ip": "10.0.0.99",
                "target": "FILESERVER-01",
                "raw": training["raw_template"].format(ip="10.0.0.99", target="FILESERVER-01"),
            },
            timeout=3
        )
    except Exception as e:
        st.error(f"Could not send test alert: {e}")


def get_filtered_alerts():
    """Return alerts based on the currently active filter."""
    alerts = st.session_state.alerts
    if st.session_state.active_filter == "Open Only":
        return [a for a in alerts if a["status"] == "OPEN"]
    elif st.session_state.active_filter == "High Severity":
        return [a for a in alerts if a["severity"] in ["CRITICAL", "HIGH"]]
    return alerts


# ============================================================
# PAGE CONFIGURATION
# Must be the very first Streamlit command called.
# ============================================================
st.set_page_config(
    page_title="SOC Sync",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ============================================================
# GLOBAL CSS STYLING
# This injects custom CSS into the Streamlit app to
# override default styles and apply the dark theme.
# ============================================================
st.markdown("""
<style>
    /* Main page background */
    .stApp {
        background-color: #0d1117;
        color: #e6edf3;
    }
    
    /* Sidebar background */
    [data-testid="stSidebar"] {
        background-color: #010409;
        border-right: 1px solid #30363d;
    }
    
    /* All text defaults */
    .stMarkdown, .stText, p, span, label {
        color: #e6edf3;
    }
    
    /* Metric cards */
    [data-testid="stMetric"] {
        background-color: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 20px;
    }
    
    [data-testid="stMetricValue"] {
        color: #e6edf3;
        font-size: 32px;
        font-weight: 600;
    }
    
    [data-testid="stMetricLabel"] {
        color: #8b949e;
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        font-weight: 500;
    }
    
    /* Buttons */
    .stButton button {
        background-color: #21262d;
        color: #e6edf3;
        border: 1px solid #30363d;
        border-radius: 6px;
        font-size: 13px;
        transition: background-color 0.2s;
    }
    
    .stButton button:hover {
        background-color: #30363d;
        border-color: #8b949e;
    }
    
    /* Link buttons */
    .stLinkButton a {
        border-radius: 6px;
        font-size: 14px;
        font-weight: 500;
        text-decoration: none;
    }
    
    /* Expander (case cards) */
    [data-testid="stExpander"] {
        background-color: #161b22;
        border: 1px solid #30363d;
        border-radius: 10px;
        margin-bottom: 12px;
    }
    
    /* Input fields */
    .stTextInput input, .stSelectbox select, .stTextArea textarea, .stNumberInput input {
        background-color: #0d1117;
        border: 1px solid #30363d;
        border-radius: 6px;
        color: #e6edf3;
        font-size: 14px;
    }
    
    .stTextInput input:focus, .stSelectbox select:focus, .stTextArea textarea:focus {
        border-color: #58a6ff;
        box-shadow: 0 0 0 3px rgba(88, 166, 255, 0.1);
    }
    
    /* Code blocks */
    .stCode, code {
        background-color: #1c2128;
        border: 1px solid #30363d;
        border-radius: 6px;
        color: #e6edf3;
        font-family: monospace;
    }
    
    /* Dividers */
    hr {
        border-color: #30363d;
        margin: 16px 0;
    }
    
    /* Success messages */
    .stSuccess {
        background-color: rgba(35, 134, 54, 0.15);
        border: 1px solid #238636;
        border-radius: 6px;
        color: #3fb950;
    }
    
    /* Error messages */
    .stError {
        background-color: rgba(248, 81, 73, 0.15);
        border: 1px solid #f85149;
        border-radius: 6px;
        color: #f85149;
    }
    
    /* Info messages */
    .stInfo {
        background-color: rgba(31, 111, 235, 0.15);
        border: 1px solid #1f6feb;
        border-radius: 6px;
        color: #58a6ff;
    }
    
    /* Hide default Streamlit footer */
    footer { display: none; }
    
    /* Hide default header */
    header { visibility: hidden; }
</style>
""", unsafe_allow_html=True)


# ============================================================
# SIDEBAR NAVIGATION
# ============================================================
with st.sidebar:
    st.markdown("### 🛡️ SOC Sync")
    st.markdown(
        "<p style='color:#8b949e; font-size:11px; margin-top:-8px;'>v1.0 — Student Project</p>",
        unsafe_allow_html=True
    )
    st.divider()
    
    # Navigation buttons
    pages = ["📊 Dashboard", "➕ New Case", "📚 Training Map", "⚙️ Settings"]
    page_keys = ["Dashboard", "New Case", "Training Map", "Settings"]
    
    for page_label, page_key in zip(pages, page_keys):
        is_active = st.session_state.current_page == page_key
        
        if is_active:
            st.markdown(
                f"<div style='background:#21262d; color:#58a6ff; padding:10px 16px; border-radius:6px; border-left:3px solid #58a6ff; font-size:14px; font-weight:500; margin-bottom:4px; cursor:pointer;'>{page_label}</div>",
                unsafe_allow_html=True
            )
        else:
            if st.button(page_label, key=f"nav_{page_key}", use_container_width=True):
                st.session_state.current_page = page_key
                st.rerun()
    
    st.divider()
    
    # Sidebar stats
    today = datetime.now().strftime("%A, %d %B %Y")
    st.markdown(
        f"<p style='color:#8b949e; font-size:11px;'>{today}</p>",
        unsafe_allow_html=True
    )
    total_cases = len(st.session_state.alerts)
    open_cases = len([a for a in st.session_state.alerts if a["status"] == "OPEN"])
    st.markdown(
        f"<p style='color:#8b949e; font-size:11px;'>Total cases: {total_cases}<br>Open: {open_cases}</p>",
        unsafe_allow_html=True
    )
    
    # Webhook status in sidebar
    st.divider()
    st.markdown(
        "<div style='background:rgba(35,134,54,0.15); border:1px solid #238636; border-radius:6px; padding:8px 12px; font-size:12px; color:#3fb950;'>● Webhook active<br><span style='color:#8b949e; font-size:11px;'>localhost:5000/alert</span></div>",
        unsafe_allow_html=True
    )


# ============================================================
# PAGE ROUTING — render the correct page based on selection
# ============================================================

current_page = st.session_state.current_page


# ============================================================
# PAGE 1 — DASHBOARD
# ============================================================
if current_page == "Dashboard":
    
    # Page title
    st.markdown(
        "<h1 style='color:#e6edf3; font-size:28px; font-weight:600; margin-bottom:4px;'>Dashboard</h1>",
        unsafe_allow_html=True
    )
    st.markdown(
        "<p style='color:#8b949e; font-size:14px; margin-bottom:20px;'>Real-time case feed — auto-updates every 5 seconds from Splunk webhook</p>",
        unsafe_allow_html=True
    )
    
    # Four metric cards
    m1, m2, m3, m4 = st.columns(4)
    total = len(st.session_state.alerts)
    open_count = len([a for a in st.session_state.alerts if a["status"] == "OPEN"])
    closed_count = total - open_count
    high_count = len([a for a in st.session_state.alerts if a["severity"] in ["CRITICAL", "HIGH"]])
    
    m1.metric("Total Cases", total)
    m2.metric("Open Cases", open_count)
    m3.metric("Closed Cases", closed_count)
    m4.metric("High Severity", high_count)
    
    st.markdown("<div style='margin-top:16px;'></div>", unsafe_allow_html=True)
    
    # Filter and control bar
    filter_col, btn_col = st.columns([3, 2])
    
    with filter_col:
        filter_options = ["All Cases", "Open Only", "High Severity"]
        cols = st.columns(len(filter_options))
        for i, (col, option) in enumerate(zip(cols, filter_options)):
            with col:
                is_active = st.session_state.active_filter == option
                btn_style = "primary" if is_active else "secondary"
                if st.button(option, key=f"filter_{i}", use_container_width=True, type=btn_style):
                    st.session_state.active_filter = option
                    st.rerun()
    
    with btn_col:
        r_col, s_col = st.columns(2)
        with r_col:
            if st.button("🔄 Refresh", use_container_width=True):
                st.rerun()
        with s_col:
            if st.button("⚡ Simulate Attack", use_container_width=True):
                simulate_attack("BruteForce")
                time.sleep(0.5)
                st.rerun()
    
    st.divider()
    
    # Case feed
    filtered_alerts = get_filtered_alerts()
    
    if not filtered_alerts:
        if total == 0:
            st.markdown("""
<div style='background:#161b22; border:1px solid #30363d; border-radius:8px; padding:48px 32px; text-align:center;'>
    <div style='font-size:48px; margin-bottom:16px;'>⏳</div>
    <h3 style='color:#e6edf3; font-weight:500; margin-bottom:8px;'>No alerts yet</h3>
    <p style='color:#8b949e; font-size:14px; margin-bottom:20px;'>Run the attack simulator or wait for Splunk to detect a real event</p>
</div>
""", unsafe_allow_html=True)
            st.code("python fake_logs.py", language="bash")
        else:
            st.info(f"No cases match the current filter: {st.session_state.active_filter}")
    
    else:
        st.markdown(
            f"<p style='color:#8b949e; font-size:13px; margin-bottom:12px;'>Showing {len(filtered_alerts)} case(s)</p>",
            unsafe_allow_html=True
        )
        
        # Render each case card, newest first
        for case in reversed(filtered_alerts):
            sev_emoji = get_severity_emoji(case["severity"])
            sev_colour = get_severity_colour(case["severity"])
            status_colour = "#3fb950" if case["status"] == "CLOSED" else "#d29922"
            
            expander_label = f"{sev_emoji} Case #{case['id']:03d} — {case['threat']}  |  {case['source_ip']} → {case['target']}  |  {case['time']}  |  {case['status']}"
            
            with st.expander(expander_label, expanded=(case["status"] == "OPEN")):
                
                # Severity stripe and case info bar
                st.markdown(
                    f"""<div style='background:#0d1117; padding:10px 16px; border-radius:6px; margin-bottom:16px; display:flex; align-items:center; gap:12px;'>
                        <span style='background:{sev_colour}22; color:{sev_colour}; border:1px solid {sev_colour}66; border-radius:20px; padding:3px 10px; font-size:12px; font-weight:600;'>{sev_emoji} {case['severity']}</span>
                        <span style='color:#8b949e; font-size:13px;'>Case #{case['id']:03d}</span>
                        <span style='color:#30363d;'>|</span>
                        <span style='color:#e6edf3; font-size:14px; font-weight:600;'>{case['threat']}</span>
                        <span style='color:#30363d;'>|</span>
                        <span style='color:#8b949e; font-size:13px;'>{case['datetime_full']}</span>
                        <span style='margin-left:auto; background:{status_colour}22; color:{status_colour}; border:1px solid {status_colour}44; border-radius:4px; padding:2px 8px; font-size:11px;'>{case['status']}</span>
                    </div>""",
                    unsafe_allow_html=True
                )
                
                # Description of the threat
                st.markdown(
                    f"<p style='color:#8b949e; font-size:13px; margin-bottom:16px; line-height:1.6;'>{case['description']}</p>",
                    unsafe_allow_html=True
                )
                
                # Two columns: incident details + training
                left_col, right_col = st.columns([1, 1], gap="large")
                
                with left_col:
                    st.markdown(
                        "<p style='color:#8b949e; font-size:12px; font-weight:600; text-transform:uppercase; letter-spacing:0.8px; margin-bottom:12px;'>Incident Details</p>",
                        unsafe_allow_html=True
                    )
                    
                    details = [
                        ("Threat Type", f"`{case['threat']}`"),
                        ("Severity", f"`{case['severity']}`"),
                        ("Source IP", f"`{case['source_ip']}`"),
                        ("Target", f"`{case['target']}`"),
                        ("Detected", case["datetime_full"]),
                        ("Status", f"`{case['status']}`"),
                    ]
                    
                    for label, value in details:
                        st.markdown(f"**{label}:** {value}")
                    
                    st.markdown(
                        "<p style='color:#8b949e; font-size:12px; font-weight:600; text-transform:uppercase; letter-spacing:0.8px; margin:16px 0 8px;'>Raw Log Evidence</p>",
                        unsafe_allow_html=True
                    )
                    st.code(case["raw"], language="text")
                
                with right_col:
                    
                    # LetsDefend section
                    st.markdown(
                        f"""<div style='background:rgba(35,134,54,0.1); border:1px solid rgba(35,134,54,0.3); border-radius:6px; padding:10px 14px; margin-bottom:12px;'>
                            <span style='color:#3fb950; font-size:13px; font-weight:600;'>🛡️ LetsDefend — Investigate This Alert</span>
                        </div>""",
                        unsafe_allow_html=True
                    )
                    
                    st.markdown(
                        f"<p style='color:#8b949e; font-size:13px; line-height:1.6; margin-bottom:12px;'>{case['training']['letsdefend_desc']}</p>",
                        unsafe_allow_html=True
                    )
                    
                    st.link_button(
                        f"Open: {case['training']['letsdefend_label']} ↗",
                        case["training"]["letsdefend_url"],
                        use_container_width=True
                    )
                    
                    st.markdown(
                        "<p style='color:#8b949e; font-size:12px; margin:8px 0 16px;'>Evidence → IOCs → Decision → Close case</p>",
                        unsafe_allow_html=True
                    )
                    
                    st.divider()
                    
                    # TryHackMe section
                    st.markdown(
                        f"""<div style='background:rgba(31,111,235,0.1); border:1px solid rgba(31,111,235,0.3); border-radius:6px; padding:10px 14px; margin-bottom:12px;'>
                            <span style='color:#58a6ff; font-size:13px; font-weight:600;'>📚 TryHackMe — Fill the Skill Gap</span>
                        </div>""",
                        unsafe_allow_html=True
                    )
                    
                    st.markdown(
                        f"<p style='color:#8b949e; font-size:13px; line-height:1.6; margin-bottom:12px;'>{case['training']['tryhackme_why']}</p>",
                        unsafe_allow_html=True
                    )
                    
                    st.link_button(
                        f"Start Room: {case['training']['tryhackme_room']} ↗",
                        case["training"]["tryhackme_url"],
                        use_container_width=True
                    )
                    
                    st.markdown(
                        f"<p style='color:#8b949e; font-size:12px; margin:8px 0 0;'>Estimated completion: {case['training']['tryhackme_time']}</p>",
                        unsafe_allow_html=True
                    )
                
                st.divider()
                
                # Actions footer
                action_col1, action_col2, action_col3 = st.columns([2, 1, 1])
                
                with action_col1:
                    st.markdown(
                        "<p style='color:#8b949e; font-size:12px; text-transform:uppercase; letter-spacing:0.5px; padding-top:6px;'>Analyst Actions</p>",
                        unsafe_allow_html=True
                    )
                
                with action_col2:
                    if case["status"] == "OPEN":
                        if st.button(f"✅ Close Case #{case['id']:03d}", key=f"close_{case['id']}", use_container_width=True):
                            case["status"] = "CLOSED"
                            st.rerun()
                    else:
                        if st.button(f"🔄 Reopen #{case['id']:03d}", key=f"reopen_{case['id']}", use_container_width=True):
                            case["status"] = "OPEN"
                            st.rerun()
                
                with action_col3:
                    if st.button(f"🗑️ Delete #{case['id']:03d}", key=f"delete_{case['id']}", use_container_width=True):
                        st.session_state.alerts = [a for a in st.session_state.alerts if a["id"] != case["id"]]
                        st.rerun()
    
    # Auto-refresh
    time.sleep(st.session_state.settings["refresh_interval"])
    st.rerun()


# ============================================================
# PAGE 2 — NEW CASE
# ============================================================
elif current_page == "New Case":
    
    st.markdown(
        "<h1 style='color:#e6edf3; font-size:28px; font-weight:600; margin-bottom:4px;'>➕ New Case</h1>",
        unsafe_allow_html=True
    )
    st.markdown(
        "<p style='color:#8b949e; font-size:14px; margin-bottom:24px;'>Manually create a case for testing or when Splunk webhook is unavailable</p>",
        unsafe_allow_html=True
    )
    
    with st.form("new_case_form", clear_on_submit=True):
        st.markdown("**Case Details**")
        
        form_col1, form_col2 = st.columns(2)
        
        with form_col1:
            threat_type = st.selectbox(
                "Threat Type",
                options=list(THREAT_TRAINING_MAP.keys()),
                help="Select the type of threat this case represents"
            )
            
            source_ip = st.text_input(
                "Source IP Address",
                value="192.168.1.45",
                placeholder="e.g. 192.168.1.45",
                help="The IP address the threat originated from"
            )
        
        with form_col2:
            severity = st.selectbox(
                "Severity",
                options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                help="How serious is this threat"
            )
            
            target = st.text_input(
                "Target Hostname",
                value="DC01",
                placeholder="e.g. DC01, SERVER-01",
                help="The system that was targeted"
            )
        
        raw_log = st.text_area(
            "Raw Log Evidence",
            placeholder="Paste the raw log line or describe what was observed",
            height=100,
            help="The actual log entry that triggered this case"
        )
        
        analyst_notes = st.text_area(
            "Analyst Notes (optional)",
            placeholder="Any additional context or initial observations",
            height=80
        )
        
        st.divider()
        
        submit_col, clear_col = st.columns([1, 1])
        
        with submit_col:
            submitted = st.form_submit_button(
                "✅ Create Case",
                use_container_width=True,
                type="primary"
            )
        
        if submitted:
            training = THREAT_TRAINING_MAP[threat_type]
            new_case = {
                "id": len(st.session_state.alerts) + 1,
                "time": datetime.now().strftime("%H:%M:%S"),
                "date": datetime.now().strftime("%d %b %Y"),
                "datetime_full": datetime.now().strftime("%d %b %Y at %H:%M:%S"),
                "threat": threat_type,
                "severity": severity,
                "source_ip": source_ip,
                "target": target,
                "status": "OPEN",
                "description": training["description"],
                "raw": raw_log if raw_log else training["raw_template"].format(ip=source_ip, target=target, username="UNKNOWN", workstation=target, event_code="UNKNOWN"),
                "training": training,
                "analyst_notes": analyst_notes,
            }
            st.session_state.alerts.append(new_case)
            st.success(f"✅ Case #{new_case['id']} created successfully. Go to Dashboard to view it.")


# ============================================================
# PAGE 3 — TRAINING MAP
# ============================================================
elif current_page == "Training Map":
    
    st.markdown(
        "<h1 style='color:#e6edf3; font-size:28px; font-weight:600; margin-bottom:4px;'>📚 Training Map</h1>",
        unsafe_allow_html=True
    )
    st.markdown(
        "<p style='color:#8b949e; font-size:14px; margin-bottom:24px;'>Complete reference of all threat types, matched TryHackMe rooms, and LetsDefend scenarios</p>",
        unsafe_allow_html=True
    )
    
    # Progress summary
    trained_count = len(st.session_state.trained_threats)
    total_threats = len(THREAT_TRAINING_MAP)
    progress_pct = trained_count / total_threats if total_threats > 0 else 0
    
    st.markdown("**Your Training Coverage**")
    st.progress(progress_pct)
    st.markdown(
        f"<p style='color:#8b949e; font-size:13px; margin-bottom:24px;'>{trained_count} of {total_threats} threat types trained — {int(progress_pct * 100)}% coverage</p>",
        unsafe_allow_html=True
    )
    
    st.divider()
    
    # One card per threat type
    for threat_name, training in THREAT_TRAINING_MAP.items():
        is_trained = threat_name in st.session_state.trained_threats
        status_text = "✅ Trained" if is_trained else "○ Not completed"
        status_colour = "#3fb950" if is_trained else "#8b949e"
        
        with st.expander(f"{'✅' if is_trained else '⬜'} {threat_name} — {training['tryhackme_room']}", expanded=False):
            
            t_col, ld_col = st.columns(2, gap="large")
            
            with t_col:
                st.markdown(
                    "<p style='color:#58a6ff; font-size:12px; font-weight:600; text-transform:uppercase; letter-spacing:0.8px; margin-bottom:8px;'>TryHackMe Room</p>",
                    unsafe_allow_html=True
                )
                st.markdown(f"**{training['tryhackme_room']}**")
                st.markdown(
                    f"<p style='color:#8b949e; font-size:13px; line-height:1.6; margin-bottom:8px;'>{training['tryhackme_why']}</p>",
                    unsafe_allow_html=True
                )
                st.markdown(
                    f"<p style='color:#8b949e; font-size:12px; margin-bottom:12px;'>⏱️ Estimated: {training['tryhackme_time']}</p>",
                    unsafe_allow_html=True
                )
                st.link_button(
                    f"Start Room: {training['tryhackme_room']} ↗",
                    training["tryhackme_url"],
                    use_container_width=True
                )
            
            with ld_col:
                st.markdown(
                    "<p style='color:#3fb950; font-size:12px; font-weight:600; text-transform:uppercase; letter-spacing:0.8px; margin-bottom:8px;'>LetsDefend Scenario</p>",
                    unsafe_allow_html=True
                )
                st.markdown(f"**{training['letsdefend_label']}**")
                st.markdown(
                    f"<p style='color:#8b949e; font-size:13px; line-height:1.6; margin-bottom:12px;'>{training['letsdefend_desc']}</p>",
                    unsafe_allow_html=True
                )
                st.link_button(
                    f"Open: {training['letsdefend_label']} ↗",
                    training["letsdefend_url"],
                    use_container_width=True
                )
            
            st.divider()
            
            mark_col, _ = st.columns([1, 2])
            with mark_col:
                if is_trained:
                    if st.button(f"Mark {threat_name} as not completed", key=f"untrain_{threat_name}"):
                        st.session_state.trained_threats.remove(threat_name)
                        st.rerun()
                else:
                    if st.button(f"✅ Mark {threat_name} as trained", key=f"train_{threat_name}", type="primary"):
                        st.session_state.trained_threats.append(threat_name)
                        st.rerun()


# ============================================================
# PAGE 4 — SETTINGS
# ============================================================
elif current_page == "Settings":
    
    st.markdown(
        "<h1 style='color:#e6edf3; font-size:28px; font-weight:600; margin-bottom:4px;'>⚙️ Settings</h1>",
        unsafe_allow_html=True
    )
    st.markdown(
        "<p style='color:#8b949e; font-size:14px; margin-bottom:24px;'>Configure SOC Sync behaviour and connections</p>",
        unsafe_allow_html=True
    )
    
    # Card 1 — Webhook configuration
    with st.expander("🔗 Webhook Configuration", expanded=True):
        w_col1, w_col2 = st.columns(2)
        
        with w_col1:
            new_port = st.number_input(
                "Flask webhook port",
                value=st.session_state.settings["webhook_port"],
                min_value=1024,
                max_value=65535,
                help="The port Splunk sends its webhook to. Must match what you set in Splunk."
            )
            st.caption("Set this same value as your Splunk webhook URL — http://localhost:[port]/alert")
        
        with w_col2:
            new_interval = st.number_input(
                "Auto refresh interval (seconds)",
                value=st.session_state.settings["refresh_interval"],
                min_value=2,
                max_value=60,
                help="How often the dashboard automatically checks for new cases"
            )
        
        st.divider()
        st.markdown("**Webhook Status**")
        st.markdown(
            """<div style='background:rgba(35,134,54,0.15); border:1px solid #238636; border-radius:6px; padding:12px 16px;'>
                <span style='color:#3fb950; font-size:14px;'>✅ Active — Flask is running and listening on localhost:5000/alert</span><br>
                <span style='color:#8b949e; font-size:12px; margin-top:4px; display:block;'>Splunk should send its webhook POST request to this URL</span>
            </div>""",
            unsafe_allow_html=True
        )
    
    st.markdown("<div style='margin-top:12px;'></div>", unsafe_allow_html=True)
    
    # Card 2 — About
    with st.expander("ℹ️ About This Project", expanded=True):
        a_col1, a_col2 = st.columns(2)
        
        with a_col1:
            analyst_name = st.text_input(
                "Your Name",
                value=st.session_state.settings["analyst_name"],
                placeholder="Enter your full name"
            )
            student_id = st.text_input(
                "Student ID",
                value=st.session_state.settings["student_id"],
                placeholder="Enter your student ID"
            )
        
        with a_col2:
            institution = st.text_input(
                "Institution",
                value=st.session_state.settings["institution"],
                placeholder="Enter your university or college name"
            )
        
        st.markdown(
            """<div style='background:#161b22; border:1px solid #30363d; border-radius:6px; padding:16px; margin-top:12px;'>
                <p style='color:#8b949e; font-size:13px; margin:0 0 6px;'><strong style='color:#e6edf3;'>Project:</strong> SOC Sync — Real-Time Threat Detection and Training Pipeline</p>
                <p style='color:#8b949e; font-size:13px; margin:0 0 6px;'><strong style='color:#e6edf3;'>Tools integrated:</strong> Splunk SIEM, TryHackMe, LetsDefend</p>
                <p style='color:#8b949e; font-size:13px; margin:0 0 6px;'><strong style='color:#e6edf3;'>Built with:</strong> Python 3, Streamlit, Flask</p>
                <p style='color:#8b949e; font-size:13px; margin:0;'><strong style='color:#e6edf3;'>Version:</strong> 1.0.0</p>
            </div>""",
            unsafe_allow_html=True
        )
        
        st.divider()
        
        if st.button("💾 Save Settings", type="primary"):
            st.session_state.settings["webhook_port"] = new_port
            st.session_state.settings["refresh_interval"] = new_interval
            st.session_state.settings["analyst_name"] = analyst_name
            st.session_state.settings["student_id"] = student_id
            st.session_state.settings["institution"] = institution
            st.success("✅ Settings saved successfully")
    
    st.markdown("<div style='margin-top:12px;'></div>", unsafe_allow_html=True)
    
    # Card 3 — Danger zone
    with st.expander("⚠️ Danger Zone", expanded=False):
        st.markdown(
            "<p style='color:#8b949e; font-size:13px;'>These actions cannot be undone. Use only when you need to reset the system.</p>",
            unsafe_allow_html=True
        )
        
        danger_col1, danger_col2 = st.columns(2)
        
        with danger_col1:
            if st.button("🗑️ Clear All Cases", use_container_width=True):
                st.session_state.alerts = []
                st.success("All cases cleared")
                st.rerun()
        
        with danger_col2:
            if st.button("🔄 Reset Training Progress", use_container_width=True):
                st.session_state.trained_threats = []
                st.success("Training progress reset")
                st.rerun()
