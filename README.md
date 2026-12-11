# soc-analyst-portfolio
Hi there! I'm L.Elaine U.Cawas 👋

Target Role: Remote Tier 1 SOC Analyst


Welcome to my security operations portfolio! I’m making the leap into cybersecurity after 8+ years in healthcare data systems, public health surveillance reporting, and compliance operations. Along the way, I developed a deep appreciation for clean documentation, careful verification, and knowing when to escalate an issue—habits that carry straight into defensive security.
I hold CompTIA Security+ and have completed training through the Google Cybersecurity and Cisco Cyber Defense Analyst programs. Right now, I’m focused on sharpening my hands-on alert triage, log analysis, and incident response skills.


CERTIFICATIONS

• CompTIA Security+ (SY0-701) — Nov 2026

• Certified SOC Analyst Examination Certificate — TCL Cyber Ledger (Score: 960/1000)

• Cisco Networking Academy: Cyber Defense Analyst Career Path

• Google Cybersecurity Professional Certificate** — [View Course Verification Links](./credentials.md)

• Google IT Support Professional Certificate** — [View Course Verification Links](./credentials.md)

• Cisco Networking Academy: Computer Hardware Basics & Hardware Upgrade Support


PROJECTS

Here is what I am currently building and documenting:


*Completed

[01 - Windows Failed Logon Analysis (Event ID 4625)](./01-failed-logon-analysis/README.md):** Simulated failed SMB/IPC$ authentication attempts on Windows 11 and investigated Event ID 4625 logs using Event Viewer and PowerShell (`Get-WinEvent`) to identify brute-force and password-spraying indicators.

[02 - Phishing Email Triage & IOC Investigation](./02-phishing-email-triage/README.md):** Triaged a credential-harvesting phishing lure by analyzing SMTP headers and SPF/DKIM/DMARC records in MXToolbox, decoding and defanging Base64 URLs in CyberChef, verifying Tor exit node reputation (`15/92`) in VirusTotal, and mapping tactics to MITRE ATT&CK (`T1566.002`).

[03 - Network Traffic & Suspicious DNS/HTTP Packet Analysis](./03-wireshark-traffic-analysis/README.md):** Completed Wireshark lab examining live network captures to benchmark healthy DNS, TCP, and HTTP communications and highlight key traffic anomalies associated with Command-and-Control (C2) activity.

[04 - SIEM Log Analysis, False-Positive Tuning & Event Correlation](/04-siem-log-correlation/README.md):** Ingested Windows endpoint process (`Event ID 4688`) and authentication (`Event ID 4625`) telemetry into Splunk Enterprise, tuned SPL queries to filter out routine administrative false positives, decoded a Base64 TCP reverse-shell payload in CyberChef, and correlated a multi-stage spearphishing-to-lateral-movement attack chain mapped to MITRE ATT&CK (`T1566.001`, `T1059.001`, `T1021.002`).

[05 - Incident Response Triage, Escalation Workflow & Compliance Documentation](./05-incident-response-escalations/README.md):** Authored an end-to-end Tier 1 SOC incident ticket (`INC-2026-0842`) and standard operating playbook for a simulated healthcare Business Email Compromise (BEC), incorporating IOC enrichment (AbuseIPDB, VirusTotal), session containment, Tier 2 escalation notes, and regulatory breach-assessment protocols (RA 10173, HIPAA, NIST SP 800-61).

[06 - Automated Python & AI IOC Enrichment Triage Assistant](06-python-ai-ioc-triage/README.md):** Built a Python CLI tool integrating the VirusTotal API v3 and Google Gemini API to automate bulk IP reputation enrichment, handle API rate limits, and generate standardized Tier 1 SOC ticket summaries in Markdown.


*In Progress





RESUME & CONTACT

Thanks for stopping by! Feel free to review my resume or connect with me if you're hiring for remote Tier 1 SOC roles or want to talk shop about defensive security:

• LinkedIn: [Connect on LinkedIn](https://www.linkedin.com/in/l-e-u-1576b0413/)

• Email: elaine.u.c.affiliates@gmail.com
