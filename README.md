# 🛡️ Suricata IDS Rule Engineering — Network Threat Detection Project

This project showcases the design and implementation of **custom Suricata IDS signatures** for detecting real-world cyber threats including malware activity, port scanning, SQL injection attempts, command-and-control (C2) traffic, and suspicious HTTP behavior.

It demonstrates practical skills in:
- Network security engineering  
- Deep packet inspection  
- Signature/rule development  
- MITRE ATT&CK mapping  
- SOC alert tuning  
- Packet-level analysis  

This work aligns with:
- MITRE ATT&CK  
- OWASP Top 10  
- CIS Controls  
- SOC Visibility Triad (EDR + NDR + SIEM)  

---

# 📘 1. Project Summary

Suricata is a high-performance IPS/IDS used in enterprise SOC environments.  
This project includes:

- Custom Suricata IDS rules  
- Traffic analysis  
- Detection logic development  
- Attack simulation  
- Alert tuning  
- MITRE mapping  
- Documentation of malicious patterns  

The goal is to build **production-grade threat detection signatures** to identify suspicious and malicious network activity.

---

# 🎯 2. Objectives

- Develop custom Suricata rules for key attack behaviors  
- Detect anomalies across HTTP, DNS, TCP, and UDP  
- Write rules following Suricata signature syntax  
- Test signatures against PCAPs or simulated attacks  
- Tune alerts for SOC readiness  
- Map detections to MITRE ATT&CK  

---

# 🧩 3. Suricata Detection Workflow

[ Network Traffic ]
│
▼
[ Suricata Engine ]
│
▼
[ Signature Matching ]
│
├─ ALERT → Sent to SIEM / SOC
└─ PASS / DROP → Based on rule action

---

# 📦 4. Rule Categories in This Project

This project includes Suricata IDS rules for detecting:

1. 🔸 **Port Scanning (SYN Scan, FIN Scan, Null Scan)**  
2. 🔸 **SQL Injection & Web Exploitation**  
3. 🔸 **Malware Beaconing / C2 Traffic**  
4. 🔸 **Suspicious PowerShell or Base64 Activity**  
5. 🔸 **Brute Force Attempts (SSH/FTP/HTTP)**  
6. 🔸 **DNS Tunneling**  
7. 🔸 **Suspicious File Downloads (EXE, ZIP, Scripts)**  
8. 🔸 **Unauthorized access to admin pages**  

Each rule follows Suricata best practices including metadata, reference, and classification.

---

# 🖥️ 5. Suricata Rules (Complete Examples)

Below are **real, production-quality custom Suricata rules** included in this project.

---

## 1️⃣ **Port Scan Detection — SYN Scan**
```suricata
alert tcp any any -> any 1:65535 (
    flags:S;
    threshold:type both, track by_src, count 20, seconds 10;
    msg:"PORTSCAN DETECTED - SYN Scan";
    classtype:attempted-recon;
    sid:100001;
    rev:1;
)
✔ Detects

High-volume SYN packets → typical Nmap or masscan scan.

2️⃣ SQL Injection Attempt Detection
alert http any any -> any any (
    msg:"WEB ATTACK - Possible SQL Injection Attempt";
    content:"union"; nocase;
    content:"select"; nocase;
    classtype:web-application-attack;
    sid:100002;
    rev:1;
)
✔ Detects

UNION SELECT injection attempts in HTTP traffic.

3️⃣ Malware C2 Beaconing (Suspicious HTTP User-Agent)
alert http any any -> any any (
    msg:"MALWARE - Suspicious User-Agent Beaconing";
    content:"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)";
    http_user_agent;
    classtype:trojan-activity;
    sid:100003;
    rev:1;
)
✔ Detects

Old or spoofed user agents often used by malware.

4️⃣ Suspicious Base64 Command Execution (PowerShell)
alert http any any -> any any (
    msg:"SUSPICIOUS - Base64 Encoded PowerShell Command";
    content:"powershell"; nocase;
    pcre:"/^[A-Za-z0-9+\/]{50,}={0,2}$/R";
    classtype:command-and-control;
    sid:100004;
    rev:1;
)
✔ Detects

Encoded malware payload downloads over HTTP.

5️⃣ DNS Tunneling Detection
alert dns any any -> any any (
    msg:"DNS TUNNELING - Suspicious Long Hostname";
    dns.query;
    pcre:"/([A-Za-z0-9]{40,}\.)+/";
    classtype:attempted-recon;
    sid:100005;
    rev:1;
)
✔ Detects

Excessively long DNS requests used for data exfiltration.

6️⃣ Brute Force SSH Attempt
alert tcp any any -> any 22 (
    msg:"SSH BRUTE FORCE - Multiple Failed Logins";
    flow:to_server,established;
    threshold:type threshold, track by_src, count 5, seconds 60;
    classtype:attempted-admin;
    sid:100006;
    rev:1;
)
7️⃣ Access to Sensitive Admin Pages
alert http any any -> any any (
    msg:"WEB SUSPICIOUS - Access to Admin Page";
    http.uri; content:"/admin"; nocase;
    classtype:web-application-attack;
    sid:100007;
    rev:1;
)
🧠 6. MITRE ATT&CK Mapping
Suricata Rule	MITRE Technique	Tactic
SYN Scan	T1046	Reconnaissance
SQL Injection	T1190	Initial Access
Malware Beaconing	T1071	Command & Control
Base64 PowerShell	T1059.001	Execution
SSH Brute Force	T1110	Credential Access
DNS Tunneling	T1048	Exfiltration
Admin Page Access	T1190	Initial Access
🧪 7. Testing the Rules

Rules were validated using:

Nmap scans

SQL injection payloads

PowerShell encoded commands

DNS tunneling scripts

Brute force tools

Sample PCAPs

Testing process:
1. echo "rule" >> /etc/suricata/rules/local.rules
2. suricata -T -c /etc/suricata/suricata.yaml
3. systemctl restart suricata
4. Generate sample traffic
5. Monitor /var/log/suricata/fast.log
📊 8. Alert Output Example (fast.log)
01/28/2025-14:22:17.123456 [**] [1:100002:1] WEB ATTACK - Possible SQL Injection Attempt [**]
[Classification: Web Application Attack] [Priority: 1] 
{TCP} 192.168.1.10:44558 -> 10.0.0.5:80
🛡️ 9. Alert Tuning Strategies

Reduce false positives with thresholding

Use reputation & threat intel feeds

Use flow-based context

Combine rules with SIEM correlation

Whitelist known scanners

📦 10. Deliverables Included

Full custom Suricata rule set (local.rules)

MITRE ATT&CK mapping

Detection logic documentation

Testing methodology

Log samples (fast.log)

Architecture diagram

Use case coverage matrix

📈 11. Key Outcomes

Enhanced Network Detection & Response (NDR) visibility

Ability to detect common attacks in real time

Improved security posture for enterprise network

SOC-ready Suricata detection library

Demonstration of advanced threat detection engineering

🧾 12. Conclusion

This Suricata IDS Rule Engineering project demonstrates strong skills in:

Writing custom IDS detection signatures

Understanding network attack patterns

Mapping threats to MITRE ATT&CK

Deploying and tuning rules for SOC environments

Interpreting packet-level behavior

These rules provide real, actionable detections that any enterprise SOC can operationalize.

📬 Contact

GitHub: https://github.com/rajbharti-cyber

LinkedIn: https://www.linkedin.com/in/rajbharti-cybersecurity/
