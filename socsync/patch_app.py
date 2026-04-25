import re

def main():
    with open('app.py', 'r', encoding='utf-8') as f:
        content = f.read()

    # 1. Update webhook receiver
    # Find receive_alert function
    old_receive_alert = """@flask_app.route("/alert", methods=["POST"])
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
    }"""
    
    new_receive_alert = """@flask_app.route("/alert", methods=["POST"])
def receive_alert():
    data = request.json or {}
    threat = data.get("threat", "BruteForce")
    
    # Get training info for this threat type
    training = THREAT_TRAINING_MAP.get(threat, THREAT_TRAINING_MAP["BruteForce"])
    
    source_ip = data.get("source_ip", "192.168.1.45")
    target = data.get("target", "DC01")
    username = data.get("username", "UNKNOWN")
    workstation = data.get("workstation", "UNKNOWN")
    event_code = data.get("event_code", "UNKNOWN")
    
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
        "username": username,
        "workstation": workstation,
        "event_code": event_code,
        "status": "OPEN",
        "description": training["description"],
        "raw": data.get("raw", training["raw_template"].format(ip=source_ip, target=target, username=username, workstation=workstation, event_code=event_code)),
        "training": training,
        "analyst_notes": "",
    }"""
    content = content.replace(old_receive_alert, new_receive_alert)

    # 2. Update raw_templates
    templates = {
        "BruteForce": '"EventCode=4625 — Failed logon for {username} from {ip} on {target}. Logon Type: 3. Failure Reason: Unknown username or bad password."',
        "PortScan": '"EventCode=5157 — Windows Filtering Platform blocked connection from {ip} to {target}. 45 unique ports contacted within 30 seconds."',
        "C2_Communication": '"EventCode=5156 — Outbound network connection permitted to suspicious IP from {target}. Direction: Outbound. Destination port: 4444."',
        "DataExfiltration": '"EventCode=4663 — Object access audit. {ip} accessed 450 files on {target} within 10 minutes. Access mask: ReadData."',
        "PhishingURL": '"EventCode=4663 — Suspicious URL access detected from {target}. User accessed flagged domain. Source host: {ip}."',
        "PrivilegeEscalation": '"EventCode=4728 — A member was added to a security-enabled global group. Account: {username}. Target Group: Domain Admins. Workstation: {target}."',
        "RansomwareIndicator": '"EventCode=4663 — Mass file modification detected on {target}. 847 files renamed in 2 minutes. VSS shadow copies deleted. vssadmin spawned from user context {ip}."'
    }
    
    # Hardcoded replacements because they are unique within their blocks
    old_templates = [
        '"Multiple failed SSH authentication attempts detected. Source: {ip}. Target: {target}. Count: 6 attempts in 60 seconds."',
        '"Port scan detected from {ip}. 45 unique destination ports contacted on {target} within 30 seconds."',
        '"Outbound connection to suspicious IP detected. Source: {ip}. Destination port: 4444. Protocol: TCP. Data transferred: 2.3KB."',
        '"Abnormal outbound data volume detected. Source: {ip}. Destination: external IP. Total bytes out: 450MB in 10 minutes."',
        '"User accessed flagged phishing URL. Source host: {target}. URL: http://secure-login-verify.xyz/login. Category: credential harvesting."',
        '"User account added to Domain Admins group. Account: jsmith. Added by: SYSTEM process. Host: {target}. EventID: 4728."',
        '"Mass file modification detected on {target}. 847 files renamed in 2 minutes. VSS shadow copies deleted. vssadmin process spawned from user context."'
    ]
    
    for old, new in zip(old_templates, templates.values()):
        content = content.replace(old, new)
        
    # 3. Simulate attack button
    old_simulate = """def simulate_attack(threat_type="BruteForce"):
    \"\"\"Send a test alert directly to Flask without needing Splunk.\"\"\"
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
        st.error(f"Could not send test alert: {e}")"""

    new_simulate = """def simulate_attack(threat_type="BruteForce"):
    \"\"\"Send a test alert directly to Flask without needing Splunk.\"\"\"
    training = THREAT_TRAINING_MAP.get(threat_type, THREAT_TRAINING_MAP["BruteForce"])
    
    event_codes = {
        "BruteForce": "4625",
        "PortScan": "5157",
        "C2_Communication": "5156",
        "DataExfiltration": "4663",
        "PhishingURL": "4663",
        "PrivilegeEscalation": "4728",
        "RansomwareIndicator": "4663"
    }
    
    event_code = event_codes.get(threat_type, "UNKNOWN")
    username = "administrator"
    workstation = "WORKSTATION-14"
    
    try:
        requests.post(
            f"http://localhost:{st.session_state.settings['webhook_port']}/alert",
            json={
                "threat": threat_type,
                "severity": training["severity_default"],
                "source_ip": "10.0.0.99",
                "target": workstation,
                "username": username,
                "workstation": workstation,
                "event_code": event_code,
                "raw": training["raw_template"].format(ip="10.0.0.99", target=workstation, username=username, workstation=workstation, event_code=event_code),
            },
            timeout=3
        )
    except Exception as e:
        st.error(f"Could not send test alert: {e}")"""
    
    content = content.replace(old_simulate, new_simulate)

    # UI updates: Simulator Dropdown
    old_btn_col = """    filter_col, btn_col = st.columns([3, 2])
    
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
                st.rerun()"""

    new_btn_col = """    filter_col, btn_col = st.columns([3, 3])
    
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
        r_col, m_col, s_col = st.columns([1, 1.2, 1])
        with r_col:
            if st.button("🔄 Refresh", use_container_width=True):
                st.rerun()
        with m_col:
            sim_threat = st.selectbox("Attack", options=list(THREAT_TRAINING_MAP.keys()), label_visibility="collapsed")
        with s_col:
            if st.button("⚡ Simulate", use_container_width=True):
                simulate_attack(sim_threat)
                time.sleep(0.5)
                st.rerun()"""
                
    content = content.replace(old_btn_col, new_btn_col)
    
    # 4. instructions update
    old_missing_alert = """        if total == 0:
            st.markdown(\"\"\"
<div style='background:#161b22; border:1px solid #30363d; border-radius:8px; padding:48px 32px; text-align:center;'>
    <div style='font-size:48px; margin-bottom:16px;'>⏳</div>
    <h3 style='color:#e6edf3; font-weight:500; margin-bottom:8px;'>No alerts yet</h3>
    <p style='color:#8b949e; font-size:14px; margin-bottom:20px;'>Run the attack simulator or wait for Splunk to detect a real event</p>
</div>
\"\"\", unsafe_allow_html=True)
            st.code("python fake_logs.py", language="bash")"""

    new_missing_alert = """        if total == 0:
            st.markdown(\"\"\"
<div style='background:#161b22; border:1px solid #30363d; border-radius:8px; padding:48px 32px; text-align:center;'>
    <div style='font-size:48px; margin-bottom:16px;'>⏳</div>
    <h3 style='color:#e6edf3; font-weight:500; margin-bottom:8px;'>No alerts yet</h3>
    <p style='color:#8b949e; font-size:14px; margin-bottom:20px;'>Run the attack simulator or configure Splunk with Windows Event Logs to detect a real event</p>
</div>
\"\"\", unsafe_allow_html=True)
            st.markdown(\"\"\"
**Splunk Data Input:** Settings → Data Inputs → Local Event Log Collections → Add Security and System logs

**Splunk Webhook:** Each threat type gets its own Splunk saved alert with its own SPL query.
Webhook URL pointing to `http://localhost:5000/alert`. Webhook payload should include `event_code`, `username`, `workstation`, `source_ip`, `target`, `threat`, `severity` fields.
\"\"\")"""
    content = content.replace(old_missing_alert, new_missing_alert)
    
    # 5. Add Windows Event Log Configuration to Settings
    old_settings = """    # Card 2 — About
    with st.expander("ℹ️ About This Project", expanded=True):"""
    
    new_settings = """    # Card 1.5 — Windows Event Log Configuration
    with st.expander("📝 Windows Event Log Configuration", expanded=True):
        st.markdown(\"\"\"
        | Threat Type | Windows Event ID |
        | --- | --- |
        | BruteForce | 4625 |
        | PortScan | 5157 |
        | C2_Communication | 5156 |
        | DataExfiltration | 4663 |
        | PhishingURL | 4663 |
        | PrivilegeEscalation | 4728 |
        | RansomwareIndicator | 4663 |
        \"\"\")
        st.info("Exact Splunk Webhook URL: `http://localhost:5000/alert`")

    st.markdown("<div style='margin-top:12px;'></div>", unsafe_allow_html=True)

    # Card 2 — About
    with st.expander("ℹ️ About This Project", expanded=True):"""
    
    content = content.replace(old_settings, new_settings)
    
    with open('app.py', 'w', encoding='utf-8') as f:
        f.write(content)

if __name__ == '__main__':
    main()